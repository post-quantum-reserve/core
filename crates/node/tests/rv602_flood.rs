//! Can somebody keep every handshake with a seed from finishing? The seed is the unmodified
//! Service on 127.0.0.1. The attacker opens sockets from GROUPS address groups (127.n.0.1) at RATE
//! per second and sends nothing. The honest node comes from its own group, with a round trip of RTT ms.
mod header_chain;
use core_types::codec::block_id;
use core_types::Hash32;
use header_chain::{genesis, TestRules};
use node::p2p::finder::{self, Finder, Now};
use node::p2p::frame::{encode, magic, FrameHeader, HEADER_BYTES};
use node::p2p::message::*;
use node::p2p::network::{Clock, Config};
use node::p2p::service::Service;
use node::p2p::sync::HeaderSync;
use sha3::{Digest, Sha3_256};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::FromRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn hash(tag: u8, data: &[u8]) -> Hash32 {
    Sha3_256::new().chain_update([tag]).chain_update(data).finalize().into()
}
extern "C" {
    fn socket(a: i32, b: i32, c: i32) -> i32;
    fn bind(fd: i32, a: *const [u8; 16], l: u32) -> i32;
    fn connect(fd: i32, a: *const [u8; 16], l: u32) -> i32;
    fn close(fd: i32) -> i32;
}
fn raw(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut a = [0; 16];
    a[..2].copy_from_slice(&2u16.to_ne_bytes());
    a[2..4].copy_from_slice(&port.to_be_bytes());
    a[4..8].copy_from_slice(&ip);
    a
}
fn from(ip: [u8; 4], to: SocketAddr) -> Option<TcpStream> {
    unsafe {
        let fd = socket(2, 1, 0);
        if fd < 0 { return None; }
        if bind(fd, &raw(ip, 0), 16) != 0 || connect(fd, &raw([127, 0, 0, 1], to.port()), 16) != 0 {
            close(fd);
            return None;
        }
        Some(TcpStream::from_raw_fd(fd))
    }
}
/// Handshake and one getheaders, each reply half a round trip later in both directions.
fn check(to: SocketAddr, rtt: Duration, genesis_id: Hash32) -> &'static str {
    let Some(mut s) = from([127, 200, 0, 1], to) else { return "no socket" };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // The hello travels with the last packet of the TCP handshake.
    let hello = Message::Hello(Hello { max_version: 1, min_version: 1, genesis_id, services: 0, nonce: 77, height: 0, flags: 0, agent: String::new() });
    let mut send = |s: &mut TcpStream, m: &Message| s.write_all(&encode(m, magic(&genesis_id)).unwrap()).is_ok();
    let next = |s: &mut TcpStream| -> Option<Message> {
        let mut head = [0; HEADER_BYTES];
        s.read_exact(&mut head).ok()?;
        let h = FrameHeader::parse(&head, magic(&genesis_id)).ok()?;
        let mut p = vec![0; h.length as usize];
        s.read_exact(&mut p).ok()?;
        Message::decode(h.kind()?, &p, &hash).ok()
    };
    if !send(&mut s, &hello) { return "closed at once"; }
    if !matches!(next(&mut s), Some(Message::Hello(_))) { return "no hello"; }
    std::thread::sleep(rtt);
    if !send(&mut s, &Message::Ready) { return "closed before ready"; }
    if next(&mut s) != Some(Message::Ready) { return "closed before ready"; }
    std::thread::sleep(rtt);
    let ask = Message::GetHeaders(GetHeaders { request_id: 1, locator: vec![genesis_id], stop_id: [0; 32] });
    if !send(&mut s, &ask) { return "closed after handshake"; }
    loop {
        match next(&mut s) {
            Some(Message::Headers(_)) => return "ok",
            Some(_) => {}
            None => return "closed after handshake",
        }
    }
}
#[test]
#[ignore = "review probe that prints figures"]
fn flood() {
    let env = |n: &str, d: u64| std::env::var(n).map_or(d, |v| v.parse().unwrap());
    let rtt = Duration::from_millis(env("RTT", 100));
    let genesis_id = block_id(&hash, &genesis());
    for (groups, rate) in [(0u64, 0u64), (1, 400), (20, 100), (20, 200), (20, 300), (20, 500)] {
        let clock = Clock::System(Instant::now());
        let now = Now::read(&clock);
        let finder = Finder::new(finder::Config { private: true, ..Default::default() }, hash, [3; 32], now);
        let headers = HeaderSync::new(genesis(), TestRules { min_work: 0 }, hash, now);
        let config = Config { genesis_id, services: 0, agent: String::new(), wants_transactions: true };
        let seed = Service::start(config, finder, headers, hash, clock).unwrap();
        let addr = seed.listen(TcpListener::bind("127.0.0.1:0").unwrap()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let attacker = { let stop = stop.clone(); std::thread::spawn(move || {
            let mut held = std::collections::VecDeque::new();
            let (mut n, start) = (0u64, Instant::now());
            while groups > 0 && !stop.load(Ordering::Relaxed) {
                if let Some(s) = from([127, 1 + (n % groups) as u8, 0, 1], addr) { held.push_back(s); }
                n += 1;
                if held.len() > 40 { held.pop_front(); }
                std::thread::sleep(Duration::from_micros(n * 1_000_000 / rate).saturating_sub(start.elapsed()));
            }
            n as f64 / start.elapsed().as_secs_f64()
        }) };
        std::thread::sleep(Duration::from_millis(500));
        let mut seen = std::collections::BTreeMap::new();
        for _ in 0..20 { *seen.entry(check(addr, rtt, genesis_id)).or_insert(0) += 1; std::thread::sleep(Duration::from_millis(37)); }
        stop.store(true, Ordering::Relaxed);
        let real = attacker.join().unwrap();
        println!("RTT {:3} ms, {groups:2} groups, {real:3.0} new connections a second, of 20 checks: {seen:?}", rtt.as_millis());
    }
}
