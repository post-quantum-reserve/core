//! The lines between the nodes: each has a delay and a speed, and can be cut.
//!
//! Every host has a public address of its own, 127.x.y.1, in an address group of its own. What
//! listens there is not the host but a relay, which passes the bytes on. So the hosts need no change
//! for the tests, and see each other's addresses as they would on the internet. Lines use the time of
//! the test, not real time.

use core_types::Hash32;
use node::p2p::frame::{magic, FrameHeader, HEADER_BYTES};
use node::p2p::message::Message;
use node::rules::sha3;
use socket2::{Domain, Socket, Type};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

/// Number of a host. It is also in its address, and nodes give it as their agent.
pub type Id = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    No,
    /// Nothing gets through, and nobody is told. What was sent arrives once the line works again.
    Silent,
    /// Connections end, and no new one opens.
    Closed,
}

#[derive(Debug, Clone, Copy)]
pub struct Line {
    /// Seconds until a part arrives.
    pub delay: u64,
    /// Bytes per second.
    pub speed: u64,
    pub cut: Cut,
}

pub const PERFECT: Line = Line {
    delay: 0,
    speed: u64::MAX,
    cut: Cut::No,
};

struct State {
    /// Seconds since the test began.
    now: u64,
    stopped: bool,
    lines: HashMap<(Id, Id), Line>,
    /// Where the hosts really listen. One that is off is missing.
    hosts: HashMap<Id, SocketAddr>,
    open: Vec<Open>,
}

/// A connection that goes over a line.
struct Open {
    from: Id,
    to: Id,
    since: u64,
    sockets: [TcpStream; 2],
}

impl Open {
    fn is_open(&self) -> bool {
        self.sockets.iter().all(|s| s.peer_addr().is_ok())
    }
}

pub struct Wires {
    genesis_id: Hash32,
    state: Mutex<State>,
    changed: Condvar,
    /// Grows whenever bytes enter or leave a line.
    pub activity: AtomicU64,
}

fn pair(a: Id, b: Id) -> (Id, Id) {
    (a.min(b), a.max(b))
}

/// The address group of each host is another one.
fn ip(host: Id) -> Ipv4Addr {
    let [high, low] = (host as u16 + 1).to_be_bytes();
    Ipv4Addr::new(127, 1 + low, high, 1)
}

/// The host with this address. Honest nodes connect from 127.0.0.1, so this knows only the others.
fn host_at(address: SocketAddr) -> Option<Id> {
    let IpAddr::V4(v4) = address.ip() else {
        return None;
    };
    let [_, low, high, _] = v4.octets();
    let number = u16::from_be_bytes([high, low.checked_sub(1)?]);
    usize::from(number).checked_sub(1)
}

pub fn agent(host: Id) -> String {
    format!("host {host}")
}

/// A connection that comes from the address of `from`.
pub fn dial(from: Id, to: SocketAddr) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((ip(from), 0)).into())?;
    socket.connect(&to.into())?;
    let socket = TcpStream::from(socket);
    socket.set_nodelay(true)?;
    Ok(socket)
}

impl Wires {
    pub fn new(genesis_id: Hash32) -> Arc<Self> {
        Arc::new(Wires {
            genesis_id,
            state: Mutex::new(State {
                now: 0,
                stopped: false,
                lines: HashMap::new(),
                hosts: HashMap::new(),
                open: Vec::new(),
            }),
            changed: Condvar::new(),
            activity: AtomicU64::new(0),
        })
    }

    /// Opens the public address of a host.
    pub fn publish(self: &Arc<Self>, host: Id) -> SocketAddr {
        let listener = TcpListener::bind((ip(host), 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let wires = self.clone();
        spawn(move || {
            for socket in listener.incoming() {
                if wires.state.lock().unwrap().stopped {
                    return;
                }
                let (Ok(socket), wires) = (socket, wires.clone()) else {
                    continue;
                };
                spawn(move || drop(wires.join(socket, host)));
            }
        });
        address
    }

    pub fn is_on(&self, host: Id, listens: Option<SocketAddr>) {
        let hosts = &mut self.state.lock().unwrap().hosts;
        match listens {
            Some(address) => hosts.insert(host, address),
            None => hosts.remove(&host),
        };
    }

    pub fn set(&self, a: Id, b: Id, line: Line) {
        let mut state = self.state.lock().unwrap();
        state.lines.insert(pair(a, b), line);
        if line.cut == Cut::Closed {
            for open in &state.open {
                if pair(open.from, open.to) == pair(a, b) {
                    close(&open.sockets);
                }
            }
        }
        self.changed.notify_all();
    }

    pub fn line(&self, a: Id, b: Id) -> Line {
        let state = self.state.lock().unwrap();
        state.lines.get(&pair(a, b)).copied().unwrap_or(PERFECT)
    }

    pub fn pass(&self, seconds: u64) {
        self.state.lock().unwrap().now += seconds;
        self.changed.notify_all();
    }

    pub fn stop(&self, addresses: impl Iterator<Item = SocketAddr>) {
        {
            let mut state = self.state.lock().unwrap();
            state.stopped = true;
            state.open.iter().for_each(|open| close(&open.sockets));
        }
        self.changed.notify_all();
        // Wakes the threads that wait for somebody to connect.
        addresses.for_each(|a| drop(TcpStream::connect(a)));
    }

    /// How many connections between two hosts, for which `of` holds, are open since before this time.
    pub fn open_since(&self, before: u64, of: impl Fn(Id, Id) -> bool) -> usize {
        let state = self.state.lock().unwrap();
        let old = state
            .open
            .iter()
            .filter(|o| o.since < before && o.is_open());
        old.filter(|o| of(o.from, o.to)).count()
    }

    /// Joins a new connection to `to`. Its address or its `hello` says who opened it.
    fn join(self: &Arc<Self>, mut a: TcpStream, to: Id) -> io::Result<()> {
        a.set_nodelay(true)?;
        // One that says nothing has to get there too.
        if let Some(from) = host_at(a.peer_addr()?) {
            return self.connect(a, from, to, &[]);
        }
        let mut first = vec![0; HEADER_BYTES];
        a.read_exact(&mut first)?;
        let head = first[..].try_into().map_err(io::Error::other)?;
        let head = FrameHeader::parse(head, magic(&self.genesis_id)).map_err(io::Error::other)?;
        let mut payload = vec![0; head.length as usize];
        a.read_exact(&mut payload)?;
        let kind = head.kind().ok_or(io::ErrorKind::InvalidData)?;
        let Ok(Message::Hello(hello)) = Message::decode(kind, &payload, &sha3) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let from = hello.agent.strip_prefix("host ").map(str::parse);
        let from: Id = from
            .and_then(Result::ok)
            .ok_or(io::ErrorKind::InvalidData)?;
        first.extend(payload);
        self.connect(a, from, to, &first)
    }

    /// Carries a connection, of which `first` has been read already, until it ends.
    fn connect(self: &Arc<Self>, a: TcpStream, from: Id, to: Id, first: &[u8]) -> io::Result<()> {
        let address = self.state.lock().unwrap().hosts.get(&to).copied();
        let mut b = dial(from, address.ok_or(io::ErrorKind::ConnectionRefused)?)?;
        let mut free_at = self.now();
        let sockets = [a.try_clone()?, b.try_clone()?];
        {
            let state = &mut *self.state.lock().unwrap();
            state.open.retain(Open::is_open);
            state.open.push(Open {
                from,
                to,
                since: state.now,
                sockets,
            });
        }
        if self.travel(from, to, first.len(), &mut free_at) {
            b.write_all(first)?;
            let (c, d, wires) = (b.try_clone()?, a.try_clone()?, self.clone());
            spawn(move || wires.carry(to, from, c, d, wires.now()));
            self.carry(from, to, a, b, free_at);
        } else {
            close(&[a, b]);
        }
        Ok(())
    }

    fn carry(&self, from: Id, to: Id, mut a: TcpStream, mut b: TcpStream, mut free_at: u64) {
        let mut part = vec![0; 32_768];
        loop {
            // What is there already was sent right after the last part, and not when that arrived.
            // Else a line with a delay would carry only one part in that time.
            let _ = a.set_read_timeout(Some(Duration::from_millis(1)));
            let mut read = a.read(&mut part);
            if matches!(&read, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                let _ = a.set_read_timeout(None);
                read = a.read(&mut part);
                free_at = free_at.max(self.now());
            }
            let Ok(n @ 1..) = read else {
                break;
            };
            self.activity.fetch_add(1, Ordering::SeqCst);
            if !self.travel(from, to, n, &mut free_at) || b.write_all(&part[..n]).is_err() {
                break;
            }
            self.activity.fetch_add(1, Ordering::SeqCst);
        }
        close(&[a, b]);
    }

    /// The time of the test in milliseconds.
    fn now(&self) -> u64 {
        self.state.lock().unwrap().now * 1_000
    }

    /// Waits until this many bytes have arrived. `false` if they never will. `free_at` is when the
    /// line can send them, in milliseconds, and then when it has sent them.
    fn travel(&self, from: Id, to: Id, bytes: usize, free_at: &mut u64) -> bool {
        let mut state = self.state.lock().unwrap();
        let begin = *free_at;
        loop {
            let line = state.lines.get(&pair(from, to)).copied();
            let line = line.unwrap_or(PERFECT);
            if state.stopped || line.cut == Cut::Closed {
                return false;
            }
            let sent = begin + bytes as u64 * 1_000 / line.speed;
            if line.cut == Cut::No && state.now * 1_000 >= sent + line.delay * 1_000 {
                *free_at = sent;
                return true;
            }
            state = self.changed.wait(state).unwrap();
        }
    }
}

fn close(sockets: &[TcpStream; 2]) {
    for socket in sockets {
        let _ = socket.shutdown(Shutdown::Both);
    }
}

/// These threads need little memory for themselves, and there are thousands.
pub fn spawn(work: impl FnOnce() + Send + 'static) {
    let builder = thread::Builder::new()
        .name("wire".into())
        .stack_size(256 << 10);
    builder.spawn(work).unwrap();
}
