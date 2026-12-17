//! A plain TCP transport for the owner's own server (on the local network or
//! through a Tor SOCKS proxy the platform provides). Header, Merkle and txid
//! checks do not depend on the transport, so a TLS stream from the platform
//! can be wrapped the same way with `LineTransport`.

extern crate std;

use alloc::string::{String, ToString};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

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

/// Connect to `host:port` with a read and write timeout.
pub fn connect(addr: &str, timeout: Duration) -> Result<LineTransport<TcpStream>, Error> {
    let s = TcpStream::connect(addr).map_err(|e| Error::Transport(e.to_string()))?;
    s.set_read_timeout(Some(timeout))
        .and_then(|_| s.set_write_timeout(Some(timeout)))
        .map_err(|e| Error::Transport(e.to_string()))?;
    Ok(LineTransport::new(s))
}
