//! The host program against a card written in Rust. This runs in CI, which has no simulator.
//! `rtl.rs` runs the same program against the design itself.

use core_types::codec::{Block, Wire};
use pow_fpga::{check, mine, Job, Link, Port, JOB_BYTES, QUIET};
use pow_gpu::{pow_context, pow_hash_at};
use std::collections::VecDeque;
use std::io;
use std::time::Duration;

/// A card that follows `rtl/pow_uart.v`, and can be broken.
#[derive(Default)]
struct Card {
    /// The job that is arriving.
    partial: Vec<u8>,
    header: Vec<u8>,
    target: [u8; 32],
    next: u64,
    line: VecDeque<u8>,
    jobs: usize,
    /// Damages this byte, counted over all bytes that arrive.
    damage: Option<usize>,
    received: usize,
    /// Never answers a job.
    mute: bool,
    /// Does not report the first hit of each job.
    skips_a_hit: bool,
    /// Reports counters without looking at their hashes.
    lies: bool,
}

/// Counters the card tries before the host counts it as silent.
const PATIENCE: u64 = 1 << 14;

impl Card {
    fn message(&mut self, kind: u8, value: u64) {
        self.line.push_back(kind);
        self.line.extend(value.to_le_bytes());
    }

    fn arrive(&mut self, byte: u8) {
        if self.partial.is_empty() && byte != 0x4a {
            return;
        }
        self.partial.push(byte);
        if self.partial.len() < JOB_BYTES {
            return;
        }
        let job = std::mem::take(&mut self.partial);
        let words = job[1..].chunks(8);
        let check = words.fold(0, |sum, w| sum ^ u64::from_le_bytes(w.try_into().unwrap()));
        self.header = job[1..145].to_vec();
        self.target.copy_from_slice(&job[177..]);
        self.target.reverse();
        self.next = u64::from_le_bytes(job[25..33].try_into().unwrap());
        self.jobs += 1;
        if job[145..177] != pow_context(&self.header) {
            self.target = [0; 32]; // The real card would search for hashes nobody asked for.
        }
        if !self.mute {
            self.message(0x4a, check);
        }
        if self.skips_a_hit {
            self.search();
            self.line.truncate(9);
        }
    }

    fn search(&mut self) {
        if self.target == [0; 32] || self.header.is_empty() {
            return;
        }
        for _ in 0..PATIENCE {
            let counter = self.next;
            self.next = counter.wrapping_add(1);
            if self.lies || pow_hash_at(&self.header, counter) <= self.target {
                return self.message(0x48, counter);
            }
        }
    }
}

impl Port for Card {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        for byte in bytes {
            let wrong = self.damage == Some(self.received);
            self.received += 1;
            self.arrive(if wrong { byte ^ 0x10 } else { *byte });
        }
        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8], _: Duration) -> io::Result<usize> {
        // Seven bytes at a time, so that messages arrive in parts and together with the next one.
        if self.line.len() < 7 {
            self.search();
        }
        let count = self.line.len().min(7).min(buffer.len());
        for (slot, byte) in buffer.iter_mut().zip(self.line.drain(..count)) {
            *slot = byte;
        }
        Ok(count)
    }

    fn quiet(&mut self, time: Duration) -> io::Result<()> {
        if time > Duration::from_millis(134) {
            self.partial.clear();
        }
        Ok(())
    }
}

const WAIT: Duration = Duration::from_secs(1);

/// About one hash in 256 meets it.
fn job(seed: u8, first: u64) -> Job {
    let mut header: [u8; 144] = std::array::from_fn(|i| (i as u8).wrapping_mul(7) ^ seed);
    header[24..32].copy_from_slice(&first.to_le_bytes());
    let mut target = [0xff; 32];
    target[0] = 0;
    Job { header, target }
}

fn want(job: &Job, first: u64, count: usize) -> Vec<u64> {
    let counters = (0..).map(|i| first.wrapping_add(i));
    let hits = counters.filter(|c| pow_hash_at(&job.header, *c) <= job.target);
    hits.take(count).collect()
}

fn hits(link: &mut Link<Card>, count: usize) -> Vec<u64> {
    let hit = |_| link.next_hit(WAIT).unwrap().expect("a hit").counter;
    (0..count).map(hit).collect()
}

#[test]
fn hits_belong_to_the_job_and_carry_its_counters() {
    let mut link = Link::new(Card::default());
    assert!(link.next_hit(WAIT).is_err(), "no job yet");
    for (seed, first) in [(1, 0), (2, u64::MAX - 700), (3, 1 << 63)] {
        let job = job(seed, first);
        link.load(&job).unwrap();
        assert_eq!(hits(&mut link, 5), want(&job, first, 5));
    }
    assert_eq!(link.port().jobs, 3, "each job is sent once");
    // The target is a number with its highest byte first. No hash is 0.
    let none = Job {
        target: [0; 32],
        ..job(4, 0)
    };
    link.load(&none).unwrap();
    assert_eq!(link.next_hit(WAIT).unwrap(), None);
}

/// The host starts while the card is in the middle of something else.
#[test]
fn a_card_in_any_state_gets_in_step() {
    for (partial, line) in [(1, 0), (100, 4), (208, 9 * 200 + 5), (0, 9 * 300 + 8)] {
        let mut card = Card {
            partial: vec![0x4a; partial],
            ..Card::default()
        };
        let old = [0x48, 1, 2, 3, 4, 5, 6, 7, 0x4a];
        card.line = old.into_iter().cycle().skip(3).take(line).collect();
        let mut link = Link::new(card);
        let job = job(9, 50);
        link.load(&job).unwrap();
        assert_eq!(hits(&mut link, 3), want(&job, 50, 3));
        assert_eq!(link.port().jobs, 1, "{partial}, {line}");
    }
}

/// One damaged byte anywhere in a job. The host notices and sends it again.
#[test]
fn a_damaged_job_is_sent_again() {
    // Every hash is a hit, so a wrong job floods the line.
    let [first, second] = [5, 6].map(|seed| Job {
        target: [0xff; 32],
        ..job(seed, 0)
    });
    for byte in 0..JOB_BYTES {
        let mut link = Link::new(Card {
            damage: Some(JOB_BYTES + byte),
            ..Card::default()
        });
        link.load(&first).unwrap();
        link.load(&second).unwrap();
        assert_eq!(hits(&mut link, 2), [0, 1], "byte {byte}");
    }
}

#[test]
fn a_card_that_does_not_answer_is_an_error() {
    let mut link = Link::new(Card {
        mute: true,
        ..Card::default()
    });
    assert!(link.load(&job(1, 0)).is_err());
    assert_eq!(link.port().jobs, 3);
    assert!(link.next_hit(WAIT).is_err());
}

#[test]
fn a_false_hit_and_an_unknown_message_are_errors() {
    let mut link = Link::new(Card {
        lies: true,
        ..Card::default()
    });
    // Counter 0 of this job is not a hit.
    let job = job(7, 0);
    assert_ne!(want(&job, 0, 1), [0]);
    link.load(&job).unwrap();
    assert!(link.next_hit(WAIT).is_err());

    link.port().lies = false;
    let error = link.next_hit(WAIT).unwrap_err().to_string();
    assert!(error.contains("no job"), "{error}");
    link.load(&job).unwrap();
    // One or two hits are on the line before each of these messages.
    let counter = want(&job, 0, 1)[0];
    link.port().message(0x49, counter);
    assert!((0..3).any(|_| link.next_hit(WAIT).is_err()));
    // A new job helps.
    link.load(&job).unwrap();
    link.port().message(0x4c, counter);
    let others_lost = |_| link.next_hit(WAIT).unwrap().filter(|hit| hit.others_lost);
    let hit = (0..3).find_map(others_lost).expect("the message");
    assert_eq!(hit.counter, counter);
}

#[test]
fn check_finds_a_card_that_skips_or_invents_hits() {
    assert_eq!(check(&mut Link::new(Card::default()), 512).unwrap(), 4);
    let skips_a_hit = Card {
        skips_a_hit: true,
        ..Card::default()
    };
    assert!(check(&mut Link::new(skips_a_hit), 512).is_err());
    let lies = Card {
        lies: true,
        ..Card::default()
    };
    assert!(check(&mut Link::new(lies), 512).is_err());
}

/// A node of the local test network in this process takes the blocks.
#[test]
fn mined_blocks_become_the_tip() {
    use devnet::genesis::{genesis_block, GENESIS_ID};
    use node_rpc::{client::call, hex::decode, server::Server, service::Node};
    use serde_json::{json, Value};

    let dir = std::env::temp_dir().join(format!("pow-fpga-mine-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let store = node::chain::ChainStore::open(
        node::fs::DirFs::open(&dir).unwrap(),
        1 << 24,
        node::index::MemoryIndex::default(),
        devnet::rules::regtest(node::spending::Spending::REAL),
        GENESIS_ID,
        &genesis_block().unwrap(),
    )
    .unwrap();
    let server = Server::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = server.address().unwrap();
    // 2026-12-24. The clock stands still, and block times follow the median.
    let node = Node::new("regtest", GENESIS_ID, store, || 1_798_070_400);
    std::thread::spawn(move || server.serve(std::sync::Arc::new(node)));

    let payee = [0x33; 32];
    let mut link = Link::new(Card::default());
    let height = mine(&mut link, address, payee, 3, WAIT).unwrap();
    assert_eq!(height, Some(3));
    let info: Value = call(address, "getchaininfo", json!({})).unwrap();
    assert_eq!(info["height"], 3);
    let tip: Value = call(address, "getblock", json!({ "height": 3 })).unwrap();
    let block = decode(tip["block"].as_str().unwrap()).unwrap();
    let block = Block::decode(&block).unwrap();
    let paid = block.encode().windows(32).any(|w| w == payee);
    assert!(paid, "the coinbase pays the address");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A node that refuses the block. Mining on would hide a fault of the card, the host or the node.
#[test]
fn a_refused_block_stops_the_miner() {
    use std::io::{Read, Write};
    let node = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = node.local_addr().unwrap();
    std::thread::spawn(move || {
        let block = "00".repeat(200);
        let target = format!("00{}", "ff".repeat(31));
        let template = format!(r#"{{"height":1,"target":"{target}","block":"{block}"}}"#);
        let refusal = r#"{"status":"invalid"}"#.to_owned();
        for result in [template, refusal] {
            let (mut stream, _) = node.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"}") {
                let mut part = [0; 1024];
                let count = stream.read(&mut part).unwrap();
                request.extend_from_slice(&part[..count]);
            }
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            stream.write_all((head + &body).as_bytes()).unwrap();
        }
    });
    let mut link = Link::new(Card::default());
    let error = mine(&mut link, address, [0; 32], 1, WAIT).unwrap_err();
    assert!(error.to_string().contains("invalid"), "{error}");
}

/// A pseudoterminal stands in for the USB adapter. It passes bytes through the same settings of the
/// operating system, so a control character that is changed or swallowed would show.
#[cfg(target_os = "linux")]
#[test]
fn the_serial_port_carries_every_byte() {
    use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
    use std::io::{Read, Write};

    let board = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&board).unwrap();
    unlockpt(&board).unwrap();
    let name = ptsname(&board, Vec::new()).unwrap();
    let mut port = pow_fpga::Serial::open(name.to_str().unwrap().as_ref()).unwrap();
    let mut board = std::fs::File::from(board);

    let every: Vec<u8> = (0..=255).collect();
    port.send(&every).unwrap();
    let mut got = [0; 256];
    board.read_exact(&mut got).unwrap();
    assert_eq!(got[..], every);

    board.write_all(&every).unwrap();
    let mut back = Vec::new();
    while back.len() < 256 {
        let count = port.receive(&mut got, WAIT).unwrap();
        assert_ne!(count, 0, "after {} bytes", back.len());
        back.extend_from_slice(&got[..count]);
    }
    assert_eq!(back, every);
    let start = std::time::Instant::now();
    let wait = Duration::from_millis(50);
    assert_eq!(port.receive(&mut got, wait).unwrap(), 0);
    port.quiet(QUIET).unwrap();
    assert!(start.elapsed() >= wait + QUIET);
}
