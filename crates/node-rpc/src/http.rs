//! The small part of HTTP/1.1 that JSON-RPC needs: one `POST /` per connection, with a
//! `Content-Length`. Everything else is refused.
//!
//! A web page that somebody opens on the node's computer can send requests to local ports too.
//! Three checks stop it: a browser asks before it sends `application/json` to another site, which
//! gets no permission here; a request with an `Origin` is refused; and `Host` must name this
//! computer, so that a foreign name that resolves to it does not help.

use crate::limits::{MAX_HEAD_BYTES, MAX_REQUEST_BYTES, TRANSFER_TIMEOUT};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

/// A response without a result, for a request that never reaches JSON-RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal(pub u16, pub &'static str);

/// How long the server reads on after its response. Closing at once with unread data can make the
/// caller's computer throw the response away.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// A stream whose reads and writes all end at one point in time.
struct Until<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl<'a> Until<'a> {
    fn new(stream: &'a TcpStream, time: Duration) -> Self {
        Until {
            stream,
            deadline: Instant::now() + time,
        }
    }

    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(Some(left))
    }
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        self.stream.read(buf)
    }
}

impl Write for Until<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.left()?)?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Reads a request and returns its body, or `None` if the caller hung up without a request.
pub fn read_request(stream: &TcpStream) -> Result<Option<Vec<u8>>, Refusal> {
    let mut from = Until::new(stream, TRANSFER_TIMEOUT);
    let failed = |e: io::Error| match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            Refusal(408, "the request took too long")
        }
        _ => Refusal(400, "the connection failed"),
    };

    let mut data = Vec::new();
    let mut chunk = [0; 4096];
    let head_len = loop {
        let end = data.windows(4).position(|w| w == b"\r\n\r\n");
        match end {
            Some(end) if end + 4 <= MAX_HEAD_BYTES => break end + 4,
            None if data.len() < MAX_HEAD_BYTES => {}
            _ => return Err(Refusal(431, "the headers are too long")),
        }
        match from.read(&mut chunk).map_err(failed)? {
            0 if data.is_empty() => return Ok(None),
            0 => return Err(Refusal(400, "the request is incomplete")),
            n => data.extend_from_slice(&chunk[..n]),
        }
    };
    let mut body = data.split_off(head_len);
    let head = parse_head(&data[..head_len - 4])?;
    if body.len() > head.content_length {
        return Err(Refusal(400, "the body is longer than its Content-Length"));
    }
    if head.expects_continue && body.is_empty() {
        let go_on = b"HTTP/1.1 100 Continue\r\n\r\n";
        Until::new(stream, TRANSFER_TIMEOUT)
            .write_all(go_on)
            .map_err(failed)?;
    }
    // The buffer grows with the data, so a false length costs no memory.
    let missing = head.content_length - body.len();
    from.take(missing as u64)
        .read_to_end(&mut body)
        .map_err(failed)?;
    if body.len() < head.content_length {
        return Err(Refusal(400, "the request is incomplete"));
    }
    Ok(Some(body))
}

#[derive(Debug, PartialEq, Eq)]
struct Head {
    content_length: usize,
    expects_continue: bool,
}

fn parse_head(head: &[u8]) -> Result<Head, Refusal> {
    let bad = Refusal(400, "this is not an HTTP/1.1 request");
    let head = std::str::from_utf8(head).map_err(|_| bad)?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some("HTTP/1.1" | "HTTP/1.0"), None) =
        (first.next(), first.next(), first.next(), first.next())
    else {
        return Err(bad);
    };
    if target != "/" {
        return Err(Refusal(404, "the only path is /"));
    }
    if method != "POST" {
        return Err(Refusal(405, "the only method is POST"));
    }

    let (mut length, mut host, mut content_type, mut expect) = (None, None, None, None);
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(bad)?;
        let value = value.trim_matches([' ', '\t']);
        let slot = match name.to_ascii_lowercase().as_str() {
            "content-length" => &mut length,
            "host" => &mut host,
            "content-type" => &mut content_type,
            "expect" => &mut expect,
            "origin" => return Err(Refusal(403, "web pages may not call this node")),
            "transfer-encoding" => return Err(Refusal(411, "a Content-Length is needed")),
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(Refusal(400, "a header is there twice"));
        }
    }
    if !host.is_some_and(names_this_computer) {
        return Err(Refusal(403, "Host must be localhost, 127.0.0.1 or [::1]"));
    }
    let media_type = content_type.unwrap_or_default().split(';').next();
    if !media_type.is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json")) {
        return Err(Refusal(415, "the Content-Type must be application/json"));
    }
    let length = length.ok_or(Refusal(411, "a Content-Length is needed"))?;
    if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Refusal(400, "the Content-Length is not a number"));
    }
    // A number that does not fit is too large as well.
    let content_length = length.parse().unwrap_or(usize::MAX);
    if content_length > MAX_REQUEST_BYTES {
        return Err(Refusal(413, "the request is too large"));
    }
    Ok(Head {
        content_length,
        expects_continue: expect.is_some_and(|e| e.eq_ignore_ascii_case("100-continue")),
    })
}

fn names_this_computer(host: &str) -> bool {
    ["localhost", "127.0.0.1", "[::1]"].iter().any(|name| {
        let port = host
            .get(..name.len())
            .filter(|start| start.eq_ignore_ascii_case(name))
            .map(|_| &host[name.len()..]);
        port.is_some_and(|port| {
            port.is_empty()
                || port
                    .strip_prefix(':')
                    .is_some_and(|port| port.parse::<u16>().is_ok())
        })
    })
}

/// Sends the response and ends the connection. Errors are ignored: the caller is gone then.
pub fn respond(stream: &TcpStream, response: Result<&[u8], Refusal>) {
    let (status, content_type, body) = match response {
        Ok(body) => (200, "application/json", body),
        Err(Refusal(status, reason)) => (status, "text/plain", reason.as_bytes()),
    };
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        if status == 200 { "OK" } else { "Refused" },
        body.len()
    );
    let mut to = Until::new(stream, TRANSFER_TIMEOUT);
    let sent = to
        .write_all(head.as_bytes())
        .and_then(|()| to.write_all(body))
        .and_then(|()| stream.shutdown(Shutdown::Write));
    if sent.is_ok() {
        let rest = Until::new(stream, DRAIN_TIMEOUT).take(2 * MAX_REQUEST_BYTES as u64);
        let _ = io::copy(&mut { rest }, &mut io::sink());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "POST / HTTP/1.1\r\nHost: localhost:19001\r\n\
                        Content-Type: application/json\r\nContent-Length: 2";

    fn status(head: &str) -> u16 {
        parse_head(head.as_bytes()).map_or_else(|refusal| refusal.0, |_| 200)
    }

    #[test]
    fn heads() {
        assert_eq!(
            parse_head(GOOD.as_bytes()),
            Ok(Head {
                content_length: 2,
                expects_continue: false
            })
        );
        for (from, to, want) in [
            ("POST", "GET", 405),
            ("POST", "OPTIONS", 405),
            ("POST / ", "POST /x ", 404),
            ("POST / ", "POST  / ", 400),
            ("HTTP/1.1", "HTTP/2", 400),
            ("HTTP/1.1", "HTTP/1.0", 200),
            ("localhost:19001", "LOCALHOST", 200),
            ("localhost:19001", "127.0.0.1:1", 200),
            ("localhost:19001", "[::1]:65535", 200),
            ("localhost:19001", "localhost:65536", 403),
            ("localhost:19001", "localhost.example.com", 403),
            ("localhost:19001", "pqr.example.com:19001", 403),
            ("localhost:19001", "", 403),
            ("Host: localhost:19001\r\n", "", 403),
            ("Host: ", "Host: localhost\r\nHost: ", 400),
            ("Host: ", "Origin: null\r\nHost: ", 403),
            ("Host: ", "Transfer-Encoding: chunked\r\nHost: ", 411),
            ("Host: ", "no colon\r\nHost: ", 400),
            ("json", "json; charset=utf-8", 200),
            ("application/json", "text/plain", 415),
            ("application/json", "application/jsonx", 415),
            ("Content-Type: application/json\r\n", "", 415),
            ("\r\nContent-Length: 2", "", 411),
            ("Length: 2", "Length: 02", 200),
            ("Length: 2", "Length: +2", 400),
            ("Length: 2", "Length: -2", 400),
            ("Length: 2", "Length: ", 400),
            ("Length: 2", "Length: 2\r\nContent-Length: 2", 400),
            ("Length: 2", "Length: 4198400", 200),
            ("Length: 2", "Length: 4198401", 413),
            ("Length: 2", "Length: 99999999999999999999999", 413),
        ] {
            assert_eq!(GOOD.matches(from).count(), 1, "{from}");
            assert_eq!(status(&GOOD.replacen(from, to, 1)), want, "{from} -> {to}");
        }
        assert_eq!(
            parse_head(b"POST / HTTP/1.1\r\nHost: \xff").err(),
            Some(Refusal(400, "this is not an HTTP/1.1 request"))
        );
    }
    /// One byte at a time does not extend the time for the whole.
    #[test]
    fn a_slow_caller_runs_out_of_time() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut slow = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        std::thread::spawn(move || {
            while slow.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let start = Instant::now();
        let mut all = Vec::new();
        let read = Until::new(&stream, Duration::from_millis(300)).read_to_end(&mut all);
        let kind = read.unwrap_err().kind();
        assert!(matches!(
            kind,
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!((300..3000).contains(&start.elapsed().as_millis()));
        assert!(!all.is_empty());
    }
}
