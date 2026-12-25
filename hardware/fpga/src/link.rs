//! The messages of `rtl/pow_uart.v`, over any serial port.

use crate::Result;
use pow_gpu::{pow_context, pow_hash_at, COUNTER_RANGE, HEADER_BYTES};
use std::io;
use std::time::Duration;

/// A job on the line: the start byte, the header, its context and the target.
pub const JOB_BYTES: usize = 1 + HEADER_BYTES + 32 + 32;

/// Silence after which the card has dropped a job that stopped halfway, more than twice the 133 ms
/// that the design waits.
pub const QUIET: Duration = Duration::from_millis(300);

/// How long the card may be silent before a job counts as unanswered. It answers when the message it
/// is sending is over, which takes less than 10 ms.
const ANSWER: Duration = Duration::from_millis(500);

/// Bytes to read while waiting for an answer: hits of the job before, two seconds of a full line.
const BACKLOG: usize = 23_040;

/// Times a job is sent before the card counts as broken.
const ATTEMPTS: u32 = 3;

const JOB: u8 = 0x4a;
const HIT: u8 = 0x48;
const HIT_AND_OTHERS_LOST: u8 = 0x4c;
const MESSAGE_BYTES: usize = 9;

/// A serial line to a card.
pub trait Port {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()>;

    /// Reads what has arrived, at least one byte unless none comes within `wait`. Returns how many.
    fn receive(&mut self, buffer: &mut [u8], wait: Duration) -> io::Result<usize>;

    /// Sends nothing for `time`, counted from the end of the last byte sent.
    fn quiet(&mut self, time: Duration) -> io::Result<()>;
}

/// What the card searches: `header` with counters from the one in it upwards, modulo 2^64, for
/// hashes that are at most `target`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub header: [u8; HEADER_BYTES],
    /// Highest byte first.
    pub target: [u8; 32],
}

impl Job {
    /// The hash that decides, on the CPU.
    pub fn hash_at(&self, counter: u64) -> [u8; 32] {
        pow_hash_at(&self.header, counter)
    }

    /// How many counters after the first one of the job this one is tried.
    pub fn offset(&self, counter: u64) -> u64 {
        let mut first = [0; 8];
        first.copy_from_slice(&self.header[COUNTER_RANGE]);
        counter.wrapping_sub(u64::from_le_bytes(first))
    }

    fn bytes(&self) -> [u8; JOB_BYTES] {
        let mut target = self.target;
        target.reverse();
        let mut bytes = [JOB; JOB_BYTES];
        let (header, rest) = bytes[1..].split_at_mut(HEADER_BYTES);
        header.copy_from_slice(&self.header);
        rest[..32].copy_from_slice(&pow_context(&self.header));
        rest[32..].copy_from_slice(&target);
        bytes
    }

    /// The value the card answers: the XOR of the job's 64-bit words.
    fn check(&self) -> [u8; 8] {
        let mut check = [0; 8];
        for (i, byte) in self.bytes()[1..].iter().enumerate() {
            check[i % 8] ^= byte;
        }
        check
    }
}

/// A counter whose hash meets the target, confirmed on the CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub counter: u64,
    /// The card found more hits than the line could carry and dropped some.
    pub others_lost: bool,
}

/// A card and the job it works on.
pub struct Link<P> {
    port: P,
    job: Option<Job>,
    /// The start of a message whose rest has not arrived.
    pending: Vec<u8>,
}

impl<P: Port> Link<P> {
    pub fn new(port: P) -> Self {
        Link {
            port,
            job: None,
            pending: Vec::new(),
        }
    }

    pub fn port(&mut self) -> &mut P {
        &mut self.port
    }

    /// Gives the card a new job and waits until it confirms it. Unread hits of the job before are
    /// dropped.
    pub fn load(&mut self, job: &Job) -> Result<()> {
        // Without a working job the state of the card is unknown: it may wait for the rest of an
        // earlier job, or take a start byte in the middle of this one for its start.
        let mut in_step = self.job.take().is_some();
        for _ in 0..ATTEMPTS {
            if !in_step {
                self.port.quiet(QUIET)?;
            }
            self.port.send(&job.bytes())?;
            if self.answered(job)? {
                self.job = Some(job.clone());
                return Ok(());
            }
            in_step = false;
        }
        Err(format!("the card did not confirm a job sent {ATTEMPTS} times").into())
    }

    /// Reads until the answer to `job`. It searches at every byte, because the start of the first
    /// message may be missing.
    fn answered(&mut self, job: &Job) -> Result<bool> {
        let mut answer = [JOB; MESSAGE_BYTES];
        answer[1..].copy_from_slice(&job.check());
        let mut seen = std::mem::take(&mut self.pending);
        let mut read = 0;
        while read < BACKLOG {
            let mut buffer = [0; 256];
            let count = self.port.receive(&mut buffer, ANSWER)?;
            if count == 0 {
                return Ok(false);
            }
            read += count;
            seen.extend_from_slice(&buffer[..count]);
            if let Some(at) = seen.windows(MESSAGE_BYTES).position(|w| w == answer) {
                self.pending = seen.split_off(at + MESSAGE_BYTES);
                return Ok(true);
            }
            seen.drain(..seen.len().saturating_sub(MESSAGE_BYTES - 1));
        }
        Ok(false)
    }

    /// The next hit of the job, or `None` if nothing arrives for `wait`. A false hit or a message
    /// that makes no sense is an error. After one, a new job can be loaded.
    pub fn next_hit(&mut self, wait: Duration) -> Result<Option<Hit>> {
        let Some(job) = self.job.take() else {
            return Err("the card has no job".into());
        };
        loop {
            while self.pending.len() < MESSAGE_BYTES {
                let mut buffer = [0; 256];
                let count = self.port.receive(&mut buffer, wait)?;
                if count == 0 {
                    self.job = Some(job);
                    return Ok(None);
                }
                self.pending.extend_from_slice(&buffer[..count]);
            }
            let message: Vec<u8> = self.pending.drain(..MESSAGE_BYTES).collect();
            let value = <[u8; 8]>::try_from(&message[1..])?;
            let others_lost = match message[0] {
                HIT => false,
                HIT_AND_OTHERS_LOST => true,
                // The job was sent twice, because its first answer came late.
                JOB if value == job.check() => continue,
                kind => return Err(format!("the card sent a message of type {kind:#04x}").into()),
            };
            let counter = u64::from_le_bytes(value);
            if job.hash_at(counter) > job.target {
                return Err(format!("the card reported a false hit, counter {counter:#x}").into());
            }
            self.job = Some(job);
            return Ok(Some(Hit {
                counter,
                others_lost,
            }));
        }
    }
}
