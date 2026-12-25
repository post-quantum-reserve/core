//! BIP32 public derivation and the BIP84 / BIP86 scripts, against the test
//! vectors published in those BIPs (each licensed under the 2-clause BSD licence).

mod support;

work_harness::count_allocations!();

use aegis_check::bip32::{p2tr_keys, p2wpkh_script, Bip32Error, Enrollment, Xpub};
use aegis_check::rules::{Chain, PerChain, ScriptKind};
use support::{hex, to_hex};

const H: u32 = 0x8000_0000;

/// The witness program of a bech32 / bech32m address: its data part without the
/// witness version and checksum, regrouped from 5-bit to 8-bit values.
fn witness_program(addr: &str) -> Vec<u8> {
    const CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let data = &addr[addr.rfind('1').unwrap() + 1..];
    let vals: Vec<u32> = data
        .chars()
        .map(|c| CHARSET.find(c).unwrap() as u32)
        .collect();
    let payload = &vals[1..vals.len() - 6];
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for v in payload {
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// BIP32 test vector 1: `m/0H/1/2H/2` to `m/0H/1/2H/2/1000000000` is a
/// non-hardened step, so it can be done from the public key alone.
#[test]
fn bip32_vector_1_public_step() {
    let parent = Xpub::parse("xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV").unwrap();
    let want = Xpub::parse("xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy").unwrap();
    assert_eq!(parent.child(1_000_000_000).unwrap(), want);
    assert_eq!(parent.child(H), Err(Bip32Error::Hardened));
}

#[test]
fn xpub_checksum_and_length() {
    let good = "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV";
    let mut bad: Vec<char> = good.chars().collect();
    let last = bad.len() - 1;
    bad[last] = if bad[last] == 'V' { 'W' } else { 'V' };
    let bad: String = bad.into_iter().collect();
    assert_eq!(Xpub::parse(&bad), Err(Bip32Error::Checksum));
    assert_eq!(
        Xpub::parse(&good[..good.len() - 1]),
        Err(Bip32Error::Length)
    );
    assert_eq!(Xpub::parse("0OIl"), Err(Bip32Error::Base58));
}

/// BIP 32 serializes a public key as 0x02 or 0x03 and its x. SEC 1 libraries
/// also read 0x05 and an x ("compact"), which is no BIP 32 key.
#[test]
fn an_xpub_key_starts_with_02_or_03() {
    use sha2::{Digest, Sha256};
    const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    // Version xpub, depth 1, then parent, index and chain code 0, and x = 1,
    // which is on the curve: 1 + 7 = 8 is a square mod p.
    let xpub = |prefix: u8| {
        let mut b = vec![0x04, 0x88, 0xb2, 0x1e, 1];
        b.resize(45, 0);
        b.push(prefix);
        b.resize(77, 0);
        b.push(1);
        let check = Sha256::digest(Sha256::digest(&b));
        b.extend_from_slice(&check[..4]);
        let mut digits: Vec<u32> = Vec::new();
        for byte in b {
            let mut carry = byte as u32;
            for d in &mut digits {
                carry += *d << 8;
                *d = carry % 58;
                carry /= 58;
            }
            while carry > 0 {
                digits.push(carry % 58);
                carry /= 58;
            }
        }
        digits
            .iter()
            .rev()
            .map(|d| B58[*d as usize] as char)
            .collect::<String>()
    };
    for prefix in 0..=255u8 {
        let got = Xpub::parse(&xpub(prefix));
        match prefix {
            2 | 3 => assert_eq!(got.unwrap().key[0], prefix),
            _ => assert_eq!(got, Err(Bip32Error::BadKey), "{prefix:02x}"),
        }
    }
}

/// BIP84 account 0 (`zpub` version bytes are accepted as is).
#[test]
fn bip84_vectors() {
    let e = Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs").unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 + H, H, H],
    };
    for (c, i, pubkey, addr) in [
        (
            Chain::External,
            0,
            "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c",
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        ),
        (
            Chain::External,
            1,
            "03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77",
            "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g",
        ),
        (
            Chain::Internal,
            0,
            "03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6",
            "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el",
        ),
    ] {
        let k = e.derive(c, i).unwrap();
        assert_eq!(to_hex(&k.origin.key), pubkey);
        let mut want = vec![0x00, 0x14];
        want.extend(witness_program(addr));
        assert_eq!(k.script, want, "{addr}");
        assert_eq!(
            k.origin.path,
            vec![84 + H, H, H, if c == Chain::External { 0 } else { 1 }, i]
        );
        assert_eq!(k.origin.fingerprint, e.fingerprint);
        let key: [u8; 33] = hex(pubkey).try_into().unwrap();
        assert_eq!(p2wpkh_script(&key), want);
    }
}

/// BIP86 account 0: internal keys, output keys and scripts.
#[test]
fn bip86_vectors() {
    let e = Enrollment {
        kind: ScriptKind::P2tr,
        xpub: Xpub::parse("xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ").unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![86 + H, H, H],
    };
    for (c, i, internal, output) in [
        (
            Chain::External,
            0,
            "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
            "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c",
        ),
        (
            Chain::External,
            1,
            "83dfe85a3151d2517290da461fe2815591ef69f2b18a2ce63f01697a8b313145",
            "a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb",
        ),
        (
            Chain::Internal,
            0,
            "399f1b2f4393f29a18c937859c5dd8a77350103157eb880f02e8c08214277cef",
            "882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc",
        ),
    ] {
        let k = e.derive(c, i).unwrap();
        assert_eq!(to_hex(&k.origin.key), internal);
        assert_eq!(to_hex(&k.script), format!("5120{output}"));
    }
    // Either parity of the internal key gives the same x-only key and output.
    let mut odd = [0u8; 33];
    odd[0] = 0x03;
    odd[1..].copy_from_slice(&hex(
        "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
    ));
    let (ik, ok) = p2tr_keys(&odd).expect("odd-parity key lifts");
    assert_eq!(
        to_hex(&ik),
        "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115"
    );
    assert_eq!(
        to_hex(&ok),
        "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"
    );
}

/// The account table holds exactly the indices inside each chain's bound.
#[test]
fn account_table_covers_the_window() {
    let e = Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs").unwrap(),
        fingerprint: [0; 4],
        account_path: vec![84 + H, H, H],
    };
    let a = e.account(
        PerChain {
            external: Some(3),
            internal: None,
        },
        PerChain {
            external: 20,
            internal: 5,
        },
    );
    let ext = a.keys.iter().filter(|k| k.chain == Chain::External).count();
    let int = a.keys.iter().filter(|k| k.chain == Chain::Internal).count();
    assert_eq!((ext, int), (24, 5));
}

/// Base58Check of 78 bytes, for building malformed extended keys.
fn b58check(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut data = body.to_vec();
    data.extend_from_slice(&Sha256::digest(Sha256::digest(body))[..4]);
    const A: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = Vec::new();
    for &b in &data {
        let mut carry = b as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    std::iter::repeat_n('1', zeros)
        .chain(digits.iter().rev().map(|&d| A[d as usize] as char))
        .collect()
}

/// BIP 32 test vector 5: a depth-0 key with a parent fingerprint or a child
/// index is invalid. And a depth-255 key has no child (depth would wrap to 0).
#[test]
fn bip32_depth_bounds() {
    let x = Xpub::parse("xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV").unwrap();
    let body = |depth: u8, fp: [u8; 4], idx: u32| {
        let mut b = x.version.to_vec();
        b.push(depth);
        b.extend(fp);
        b.extend(idx.to_be_bytes());
        b.extend(x.chain_code);
        b.extend(x.key);
        b58check(&b)
    };
    assert!(Xpub::parse(&body(0, [0; 4], 0)).is_ok(), "encoder sanity");
    assert!(
        Xpub::parse(&body(0, [1, 2, 3, 4], 0)).is_err(),
        "fingerprint"
    );
    assert!(Xpub::parse(&body(0, [0; 4], 1)).is_err(), "child index");
    let mut deep = x.clone();
    deep.depth = 255;
    assert!(deep.child(0).is_err(), "depth 255");
}

fn bip84_enrollment() -> Enrollment {
    Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs").unwrap(),
        fingerprint: [0; 4],
        account_path: vec![84 + H, H, H],
    }
}

/// The account table is bounded: a chain whose bound is above
/// `MAX_ACCOUNT_KEYS` (for example an inflated `highest_used` from a chain
/// source) contributes no keys, which fails safe, rather than up to 2^32
/// derivations, while the other chain is still derived. An unsupported kind
/// gives no keys at all. The refusal may cost no more than deriving one key:
/// no more allocation bytes or calls (deterministic), and CPU time within a
/// wide margin of one key's, so neither a large allocation nor 2^32 empty loop
/// iterations pass.
#[test]
fn account_table_is_bounded() {
    let e = bip84_enrollment();
    let account = |external: u32| {
        e.account(
            PerChain {
                external: None,
                internal: None,
            },
            PerChain {
                external,
                internal: 0,
            },
        )
    };
    let (one_bytes, one_calls, a) = work_harness::allocations(|| account(1));
    assert_eq!(a.keys.len(), 1);
    let (one_cpu, _) = work_harness::cpu_time(|| account(1));
    let (bytes, calls, a) = work_harness::allocations(|| account(u32::MAX));
    assert!(a.keys.is_empty());
    assert!(
        bytes <= one_bytes && calls <= one_calls,
        "{bytes} bytes in {calls} allocations, more than the {one_bytes} in {one_calls} for one key"
    );
    let (cpu, _) = work_harness::cpu_time(|| account(u32::MAX));
    let limit = one_cpu.max(std::time::Duration::from_millis(1)) * 20;
    assert!(cpu <= limit, "{cpu:?} of CPU time, more than {limit:?}");
    let a = e.account(
        PerChain {
            external: Some(u32::MAX - 1),
            internal: None,
        },
        PerChain {
            external: 20,
            internal: 20,
        },
    );
    // The oversized chain derives nothing; the other is still derived.
    assert!(a.keys.iter().all(|k| k.chain == Chain::Internal));
    assert_eq!(a.keys.len(), 20);
    let a = e.account(
        PerChain {
            external: None,
            internal: Some(u32::MAX - 1),
        },
        PerChain {
            external: 20,
            internal: 20,
        },
    );
    assert!(a.keys.iter().all(|k| k.chain == Chain::External));
    assert_eq!(a.keys.len(), 20);
    let mut other = e.clone();
    other.kind = ScriptKind::P2pkh;
    assert!(other
        .account(
            PerChain {
                external: None,
                internal: None
            },
            PerChain {
                external: 5,
                internal: 5
            }
        )
        .keys
        .is_empty());
}

/// The enrolled xpub must sit at the end of the recorded account path: its
/// depth is the path length and its child number the path's last step.
/// Otherwise the origins the phone expects would not be the xpub's keys.
#[test]
fn enrollment_xpub_must_match_its_path() {
    let e = bip84_enrollment();
    assert!(e.derive(Chain::External, 0).is_ok());
    let mut short = e.clone();
    short.account_path = vec![84 + H, H];
    assert_eq!(short.derive(Chain::External, 0), Err(Bip32Error::BadKey));
    let mut wrong = e.clone();
    wrong.account_path = vec![84 + H, H, 1 + H];
    assert_eq!(wrong.derive(Chain::External, 0), Err(Bip32Error::BadKey));
}

/// An over-long string is refused before any Base58 work: 82 bytes need at
/// most 112 Base58 characters, so strings of 2,000 and 16,000 characters must
/// fail in near-linear work (Base58 decoding is quadratic in the length).
#[test]
fn overlong_xpub_string_fails_in_near_linear_work() {
    work_harness::assert_near_linear(
        "overlong xpub",
        2_000,
        |k| "z".repeat(k),
        |s| {
            assert_eq!(Xpub::parse(s), Err(Bip32Error::Length));
        },
    );
}

/// A window above 1,000 is the rules' `WindowTooLarge` (HOLD). The table is
/// still derived while the bound is within `MAX_ACCOUNT_KEYS`, so the owner's
/// own change is still recognised and does not turn that HOLD into an
/// `UnknownOutput` REJECT.
#[test]
fn wide_window_still_derives_the_table() {
    let a = bip84_enrollment().account(
        PerChain {
            external: None,
            internal: None,
        },
        PerChain {
            external: 1,
            internal: 1001,
        },
    );
    assert_eq!(a.keys.len(), 1002);
}
