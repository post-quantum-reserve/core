//! What the address table and the list of addresses passed on hold in memory at their limits
//! (`docs/p2p-wire.md` §11.2, G20 and G27; lesson L-261222-xsbe).

work_harness::count_allocations!();

use node::p2p::finder::{Config, Finder, Now};
use node::p2p::message::{AddrEntry, Hello};
use node::p2p::peers::{Group, PeerId};
use node::p2p::table::{Table, MAX_ENTRIES};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use work_harness::peak_memory;

const START: u64 = 1_800_000_000;
const MIB: u64 = 1 << 20;

/// Quick, and good enough to spread addresses.
fn hash(_: u8, data: &[u8]) -> [u8; 32] {
    let mix = |h: u64, b: &u8| (h ^ u64::from(*b)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let h = data.iter().fold(1, |h, b| mix(h, b).rotate_left(29));
    let mut out = [0; 32];
    out[..8].copy_from_slice(&(h ^ (h >> 31)).to_le_bytes());
    out
}

fn addr(n: u32) -> SocketAddr {
    let [_, a, b, c] = n.to_be_bytes();
    let ip = [0x24, a, b, c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    SocketAddr::new(IpAddr::from(ip), 8_000)
}

fn claim(n: u32) -> AddrEntry {
    AddrEntry {
        last_seen: START,
        services: 0,
        ip: addr(n).ip(),
        port: 8_000,
    }
}

/// G20: a full table stays below 16 MiB, also while it fills up and while its addresses change.
#[test]
fn a_full_address_table() {
    let (bytes, _) = peak_memory(|| {
        let mut table = Table::new([1; 32], hash);
        for n in 0.. {
            table.worked(addr(n), 0, START);
            let sender = Group::of(addr(n % 5_000).ip());
            table.heard(addr(n + (1 << 23)), &claim(n), sender, START);
            if n % 65_536 == 0 && table.len() == MAX_ENTRIES {
                break;
            }
        }
        for n in 0..200_000 {
            table.remove(&addr(n + (1 << 23)));
            let sender = Group::of(addr(n % 5_000).ip());
            table.heard(addr(n + (3 << 22)), &claim(n), sender, START);
        }
    });
    assert!(bytes < 16 * MIB, "{bytes} bytes");
    println!("G20: {bytes} bytes");
}

/// G27: 100,000 addresses in as many groups, which is the worst case, stay below 32 MiB.
#[test]
fn addresses_passed_on() {
    let now = Now {
        unix: START,
        mono: Duration::ZERO,
    };
    let hello = Hello {
        max_version: 1,
        min_version: 1,
        genesis_id: [0; 32],
        services: 0,
        nonce: 0,
        height: 0,
        flags: 1,
        agent: String::new(),
    };
    let mut finder = Finder::new(Config::default(), hash, [1; 32], now);
    for id in 0..3 {
        finder.connected(PeerId(id), addr(id as u32), None, &hello, now);
    }
    let (bytes, passed) = peak_memory(|| {
        let send = |n| finder.addresses(PeerId(0), &[claim(n)], 1, now).len();
        (10..150_010).map(send).sum::<usize>()
    });
    assert_eq!(passed, 300_000);
    assert!(bytes < 32 * MIB, "{bytes} bytes");
    println!("G27: {bytes} bytes");
}
