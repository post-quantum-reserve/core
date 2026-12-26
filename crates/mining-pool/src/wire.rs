//! What a pool and a miner's computer send each other: a length of four bytes, lowest first, and as
//! many bytes of JSON.

use crate::job::Work;
use crate::pool::Accepted;
use core_types::Hash32;
use node_rpc::hex::Hex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const VERSION: u32 = 1;

/// Bytes of one message from a miner, and from a pool.
pub const MOST_ASKED: usize = 1_024;
pub const MOST_ANSWERED: usize = 1 << 20;

/// Time for the rest of a message after its first byte, and for sending one.
pub const TRANSFER: Duration = Duration::from_secs(20);

/// Bytes of a transaction or of the log in one answer.
pub const PART: usize = 65_536;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Ask {
    /// The first message, and only that one: the name of the log that the miner wants to work for.
    Hello { version: u32, log: Hex<Hash32> },
    /// Somebody who is paid for work from this connection.
    Payee(Hex<Hash32>),
    /// The answer has the same `id`.
    Share {
        id: u64,
        job: u32,
        payee: Hex<Hash32>,
        nonce: Hex<Hash32>,
    },
    /// Bytes of a transaction of a current job, from `from` on.
    Transaction { job: u32, index: u32, from: u32 },
    /// The block before a current job.
    Parent { job: u32, from: u32 },
    /// The log from a byte position.
    Log { from: u64 },
    /// Shows that the miner is still there, and asks for the number of the latest job.
    Ping { id: u64 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Answer {
    /// The first line of the log.
    Welcome { network: String, first_line: String },
    /// A new job. Nobody asks for it.
    Job(SignedJob),
    Share {
        id: u64,
        result: Result<Accepted, String>,
    },
    /// Part of a transaction, or nothing if the job is not current any more.
    Transaction {
        job: u32,
        index: u32,
        from: u32,
        part: Option<Part>,
    },
    Parent {
        job: u32,
        from: u32,
        part: Option<Part>,
    },
    /// Whole lines, and the length of the whole log. Without any line, the log ends there, or the pool
    /// has too much to send now.
    Log {
        from: u64,
        text: String,
        length: u64,
    },
    /// The latest job, which may not be signed yet.
    Pong { id: u64, latest: Option<u32> },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    pub bytes: Hex<Vec<u8>>,
    /// Bytes of the whole.
    pub of: u32,
}

impl Part {
    pub fn cut(whole: &[u8], from: u32) -> Option<Part> {
        let rest = whole.get(from as usize..)?;
        Some(Part {
            bytes: Hex(rest[..rest.len().min(PART)].to_vec()),
            of: u32::try_from(whole.len()).ok()?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedJob {
    pub work: Work,
    /// The digest of each transaction after the first, so that a miner fetches only those that it does
    /// not have. Not signed: the header fixes the transactions.
    pub transactions: Vec<Hex<Hash32>>,
    pub signature: Hex<Vec<u8>>,
}

/// A message with its length. It is shared, because a new job goes to all miners.
pub fn encode(message: &impl Serialize) -> io::Result<Arc<[u8]>> {
    let body = serde_json::to_vec(message)?;
    let length = u32::try_from(body.len()).map_err(io::Error::other)?;
    Ok([&length.to_le_bytes()[..], &body].concat().into())
}

/// Sends all of it before the time is up, however slowly the other side reads.
pub fn send(mut stream: &TcpStream, message: &[u8]) -> io::Result<()> {
    let end = Instant::now() + TRANSFER;
    let mut rest = message;
    while !rest.is_empty() {
        stream.set_write_timeout(Some(left(end)?))?;
        match stream.write(rest) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(sent) => rest = &rest[sent..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn left(end: Instant) -> io::Result<Duration> {
    let left = end.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(ErrorKind::TimedOut.into());
    }
    Ok(left)
}

fn fill(mut stream: &TcpStream, buffer: &mut [u8], end: Instant) -> io::Result<()> {
    let mut at = 0;
    while at < buffer.len() {
        stream.set_read_timeout(Some(left(end)?))?;
        match stream.read(&mut buffer[at..]) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(read) => at += read,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Reads one message of at most `most` bytes. It may start any time within `idle`.
pub fn receive<T: DeserializeOwned>(
    stream: &TcpStream,
    most: usize,
    idle: Duration,
) -> io::Result<T> {
    let mut length = [0; 4];
    fill(stream, &mut length[..1], Instant::now() + idle)?;
    let end = Instant::now() + TRANSFER;
    fill(stream, &mut length[1..], end)?;
    let length = u32::from_le_bytes(length) as usize;
    if length > most {
        return Err(io::Error::other("a message is too long"));
    }
    let mut body = vec![0; length];
    fill(stream, &mut body, end)?;
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let one = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (one, listener.accept().unwrap().0)
    }

    fn read(message: &[u8], idle: Duration) -> io::Result<Ask> {
        let (mut one, other) = pair();
        one.write_all(message).unwrap();
        receive(&other, MOST_ASKED, idle)
    }

    #[test]
    fn messages_have_a_limit() {
        let body = format!("{{\"ping\":{{\"id\":7}}}}{}", " ".repeat(1_007));
        assert_eq!(body.len(), 1_024);
        let long = |length: u32, body: &str| [&length.to_le_bytes()[..], body.as_bytes()].concat();
        let idle = Duration::from_secs(5);
        let good = read(&long(1_024, &body), idle);
        assert!(matches!(good, Ok(Ask::Ping { id: 7 })));
        // The length is enough to refuse it. Nobody waits for the rest.
        for length in [1_025, u32::MAX] {
            let error = read(&long(length, ""), idle).unwrap_err();
            assert_eq!(error.to_string(), "a message is too long");
        }
        for body in [
            "",
            "{}",
            "{\"ping\":{}}",
            "{\"ping\":{\"id\":7,\"x\":1}}",
            "[[[[",
        ] {
            let error = read(&long(body.len() as u32, body), idle).unwrap_err();
            assert!(matches!(
                error.kind(),
                ErrorKind::InvalidData | ErrorKind::UnexpectedEof
            ));
        }
    }

    #[test]
    fn silence_ends() {
        let start = Instant::now();
        assert!(read(&[], Duration::from_millis(200)).is_err());
        assert!(start.elapsed() >= Duration::from_millis(200));
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    /// Who sends or reads one byte now and then does not get more time with each.
    #[test]
    fn a_slow_transfer_ends() {
        let (mut slow, other) = pair();
        let (reader, writer) = pair();
        let done = AtomicBool::new(false);
        let start = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                slow.write_all(&1_000_u32.to_le_bytes()).unwrap();
                while slow.write_all(b" ").is_ok() && !done.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
            scope.spawn(|| {
                let mut reader = &reader;
                let mut some = [0; 1_000];
                while reader.read(&mut some).is_ok_and(|read| read > 0)
                    && !done.load(Ordering::SeqCst)
                {
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
            let sender = scope.spawn(|| {
                let sent = send(&writer, &vec![0; 50_000_000]);
                writer.shutdown(std::net::Shutdown::Both).unwrap();
                (sent.is_err(), start.elapsed())
            });
            let got = receive::<Ask>(&other, MOST_ASKED, Duration::from_secs(5));
            let ends = [(got.is_err(), start.elapsed()), sender.join().unwrap()];
            done.store(true, Ordering::SeqCst);
            for (failed, time) in ends {
                assert!(failed);
                assert!(time >= TRANSFER && time < TRANSFER + Duration::from_secs(5));
            }
        });
    }
}
