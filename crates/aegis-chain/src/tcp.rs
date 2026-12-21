//! A plain TCP transport for the owner's own server (on the local network or
//! through a Tor SOCKS proxy the platform provides). Header, Merkle and txid
//! checks do not depend on the transport, so a TLS stream from the platform
//! can be wrapped the same way with `LineTransport`.

extern crate std;

use alloc::string::{String, ToString};
use std::io;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::electrum::Transport;
use crate::source::Error;

/// Longest reply line accepted (a 2016-header chunk is about 323 KB of hex).
pub const MAX_LINE: usize = 4 * 1024 * 1024;

/// Newline-delimited JSON over any byte stream.
pub struct LineTransport<S: Read + Write> {
    r: BufReader<S>,
}

impl<S: Read + Write> LineTransport<S> {
    pub fn new(stream: S) -> Self {
        LineTransport {
            r: BufReader::new(stream),
        }
    }
}

impl<S: Read + Write> Transport for LineTransport<S> {
    fn send(&mut self, line: &str) -> Result<(), Error> {
        let s = self.r.get_mut();
        s.write_all(line.as_bytes())
            .and_then(|_| s.write_all(b"\n"))
            .and_then(|_| s.flush())
            .map_err(|e| Error::Transport(e.to_string()))
    }

    fn recv(&mut self) -> Result<String, Error> {
        let mut buf = std::vec::Vec::new();
        let n = (&mut self.r)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut buf)
            .map_err(|e| Error::Transport(e.to_string()))?;
        if n == 0 {
            return Err(Error::Transport("closed".to_string()));
        }
        if buf.last() != Some(&b'\n') {
            return Err(Error::Transport("line too long or truncated".to_string()));
        }
        buf.pop();
        String::from_utf8(buf).map_err(|_| Error::Protocol("not UTF-8".to_string()))
    }
}

/// A TCP stream whose reads share one deadline per request. Each write
/// starts a fresh `timeout`, and every read until the next write must end
/// within it, so a server that drips a byte at a time (or a stream of
/// notifications) cannot stretch one call past `timeout`. A per-read socket
/// timeout alone restarts with every byte.
pub struct DeadlineStream {
    s: TcpStream,
    timeout: Duration,
    deadline: Instant,
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "reply deadline passed"))?;
        self.s.set_read_timeout(Some(left))?;
        self.s.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.deadline = Instant::now() + self.timeout;
        self.s.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.s.flush()
    }
}

/// Connect to `host:port`, trying the resolved addresses in turn within one
/// `timeout` in all.
/// The same timeout bounds each write, and each request from its sending to
/// the end of its reply (see `DeadlineStream`). Name resolution itself uses
/// the system resolver's own timeout.
pub fn connect(addr: &str, timeout: Duration) -> Result<LineTransport<DeadlineStream>, Error> {
    let tr = |e: std::io::Error| Error::Transport(e.to_string());
    let mut last = Error::Transport("no address".to_string());
    let mut stream = None;
    // One deadline for all resolved addresses, not `timeout` for each.
    let deadline = Instant::now() + timeout;
    for a in addr.to_socket_addrs().map_err(tr)? {
        let left = match deadline.checked_duration_since(Instant::now()) {
            Some(d) if !d.is_zero() => d,
            _ => {
                last = Error::Transport("connect deadline passed".to_string());
                break;
            }
        };
        match TcpStream::connect_timeout(&a, left) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = tr(e),
        }
    }
    let s = stream.ok_or(last)?;
    s.set_write_timeout(Some(timeout))
        .map_err(|e| Error::Transport(e.to_string()))?;
    Ok(LineTransport::new(DeadlineStream {
        s,
        timeout,
        deadline: Instant::now() + timeout,
    }))
}
