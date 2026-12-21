//! Header rules against values from Bitcoin Core (MIT): compact encoding
//! (`src/test/arith_uint256_tests.cpp`), retarget arithmetic
//! (`src/test/pow_tests.cpp`), genesis blocks and parameters
//! (`src/kernel/chainparams.cpp`), and a real mainnet block from its bench data.

mod support;

use aegis_chain::header::*;
use aegis_chain::merkle::merkle_root;
use aegis_chain::u256::U256;
use aegis_chain::{hash_from_display_hex, hash_to_display_hex, Checkpoint};
use support::{data, hex};

#[test]
fn compact_encoding_core_vectors() {
    // (bits, value as hex or None for negative/overflow, GetCompact of value)
    let ok: &[(u32, u64, u32)] = &[
        (0, 0, 0),
        (0x00123456, 0, 0),
        (0x01003456, 0, 0),
        (0x02000056, 0, 0),
        (0x03000000, 0, 0),
        (0x04000000, 0, 0),
        (0x00923456, 0, 0),
        (0x01803456, 0, 0),
        (0x02800056, 0, 0),
        (0x03800000, 0, 0),
        (0x04800000, 0, 0),
        (0x01123456, 0x12, 0x01120000),
        (0x02123456, 0x1234, 0x02123400),
        (0x03123456, 0x123456, 0x03123456),
        (0x04123456, 0x12345600, 0x04123456),
        (0x05009234, 0x92340000, 0x05009234),
    ];
    for &(bits, v, back) in ok {
        let n = U256::from_compact(bits).unwrap_or_else(|| panic!("{bits:#x}"));
        assert_eq!(n, U256::from_u64(v), "{bits:#x}");
        assert_eq!(n.to_compact(), back, "{bits:#x}");
    }
    let big = U256::from_compact(0x20123456).unwrap();
    assert_eq!(big, U256::from_u64(0x123456).shl(8 * 29));
    assert_eq!(big.to_compact(), 0x20123456);
    for bits in [0x01fedcba, 0x04923456, 0xff123456] {
        assert_eq!(U256::from_compact(bits), None, "{bits:#x}");
    }
    assert_eq!(U256::from_u64(0x80).to_compact(), 0x02008000);
}

#[test]
fn pow_limits_encode_as_genesis_bits() {
    assert_eq!(Network::Mainnet.params().pow_limit.to_compact(), 0x1d00ffff);
    assert_eq!(
        Network::Testnet4.params().pow_limit.to_compact(),
        0x1d00ffff
    );
    assert_eq!(Network::Signet.params().pow_limit.to_compact(), 0x1e0377ae);
    assert_eq!(Network::Regtest.params().pow_limit.to_compact(), 0x207fffff);
    assert_eq!(Network::Mainnet.params().interval(), 2016);
    assert_eq!(Network::Regtest.params().interval(), 144);
}

#[test]
fn retarget_core_vectors() {
    let p = Network::Mainnet.params();
    // (last height, last time, last bits, first time, expected)
    for (last_time, bits, first_time, want) in [
        (1262152739u32, 0x1d00ffffu32, 1261130161u32, 0x1d00d86au32), // get_next_work
        (1233061996, 0x1d00ffff, 1231006505, 0x1d00ffff),             // pow limit
        (1279297671, 0x1c05a3f4, 1279008237, 0x1c0168fd),             // lower limit
        (1279297671, 0x1c05a3f5, 1279297671 - 302400, 0x1c0168fd),    // rounding
        (1279008237, 0x1c05a3f4, 1279297671, 0x1c0168fd),             // negative timespan
        (1269211443, 0x1c387f6f, 1263163443, 0x1d00e1fd),             // upper limit
    ] {
        assert_eq!(
            calculate_next_work(last_time, bits, first_time, bits, &p),
            want
        );
    }
}

/// Synthetic ancestors for the difficulty rules (no proof of work needed).
struct Chain(Vec<Header>);
impl Ancestors for Chain {
    fn get(&self, h: u64) -> Option<&Header> {
        self.0.get(h as usize)
    }
}

fn hdr(time: u32, bits: u32) -> Header {
    Header {
        version: 4,
        prev: [0; 32],
        merkle_root: [0; 32],
        time,
        bits,
        nonce: 0,
    }
}

#[test]
fn first_block_time_starts_the_window() {
    // pow_tests get_next_work_first_block_time: two windows of evenly spaced blocks.
    let p = Network::Mainnet.params();
    let c = Chain(
        (0..4032)
            .map(|i| hdr(1269211443 + i * 600, 0x1c05a3f4))
            .collect(),
    );
    assert_eq!(next_work_required(&c, 4032, 0, &p).unwrap(), 0x1c05a33c);
    // Between retargets the bits carry over.
    assert_eq!(next_work_required(&c, 4031, 0, &p).unwrap(), 0x1c05a3f4);
}

#[test]
fn testnet4_min_difficulty_and_bip94() {
    let p = Network::Testnet4.params();
    let real = 0x1c05a3f4;
    let limit = 0x1d00ffff;
    let mut v: Vec<Header> = (0..2016)
        .map(|i| hdr(1_714_777_860 + i * 600, real))
        .collect();
    v[2014].bits = limit; // a min-difficulty block
    v[2015].bits = limit;
    let c = Chain(v.clone());
    // A block 20 minutes and one second after its parent may use the limit.
    let t = c.0[2015].time;
    assert_eq!(next_work_required(&c, 2016 + 1, t + 1201, &p).ok(), None); // missing parent
    let mut v2 = v.clone();
    v2.push(hdr(t + 600, real)); // height 2016, a retarget block
    let c2 = Chain(v2);
    assert_eq!(
        next_work_required(&c2, 2017, t + 600 + 1201, &p).unwrap(),
        limit
    );
    // Exactly 20 minutes is not enough: the parent's bits carry over.
    assert_eq!(
        next_work_required(&c2, 2017, t + 600 + 1200, &p).unwrap(),
        real
    );
    // Otherwise the last block that was not a min-difficulty block sets it,
    // walking back over 2014 and 2015 but not past a retarget height.
    let c3 = Chain(v);
    assert_eq!(
        next_work_required(&c3, 2015, c3.0[2014].time + 600, &p).unwrap(),
        real
    );
    // BIP 94 retargets from the period's first block, ignoring a
    // min-difficulty last block (mainnet rules would take the limit's bits).
    let r = next_work_required(&c3, 2016, 0, &p).unwrap();
    let span = (c3.0[2015].time - c3.0[0].time) as i64;
    let mainnet = Network::Mainnet.params();
    // 2015 spacings of 600 s from the first block's bits: the same window as
    // Core's pow_tests get_next_work_first_block_time, whose expected value
    // this is (and a hand computation: 0x05a3f4·256^25 · 1,209,000 / 1,209,600).
    assert_eq!(r, 0x1c05a33c);
    assert!(span < p.timespan);
    assert_ne!(
        r,
        calculate_next_work(c3.0[2015].time, limit, c3.0[0].time, limit, &mainnet)
    );
}

#[test]
fn median_time_past() {
    let c = Chain(
        [5u32, 1, 9, 3, 7, 2, 8, 4, 6, 10, 11, 0]
            .iter()
            .map(|&t| hdr(t, 0))
            .collect(),
    );
    // Heights 1..=11: {1,9,3,7,2,8,4,6,10,11,0} → median 6.
    assert_eq!(aegis_chain::header::median_time_past(&c, 11).unwrap(), 6);
    // Near genesis fewer blocks count: heights 0..=2 {5,1,9} → 5.
    assert_eq!(aegis_chain::header::median_time_past(&c, 2).unwrap(), 5);
}

fn genesis(merkle: &str, time: u32, bits: u32, nonce: u32) -> Header {
    Header {
        version: 1,
        prev: [0; 32],
        merkle_root: hash_from_display_hex(merkle).unwrap(),
        time,
        bits,
        nonce,
    }
}

#[test]
fn genesis_blocks_hash_and_meet_their_targets() {
    let main_root = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";
    for (n, h, want) in [
        (
            Network::Mainnet,
            genesis(main_root, 1231006505, 0x1d00ffff, 2083236893),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        ),
        (
            Network::Testnet4,
            genesis(
                "7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e",
                1714777860,
                0x1d00ffff,
                393743547,
            ),
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
        ),
        (
            Network::Signet,
            genesis(main_root, 1598918400, 0x1e0377ae, 52613770),
            "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
        ),
        (
            Network::Regtest,
            genesis(main_root, 1296688602, 0x207fffff, 2),
            "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
        ),
    ] {
        assert_eq!(hash_to_display_hex(&h.hash()), want, "{n:?}");
        check_pow(&h, &n.params()).unwrap();
        if n != Network::Regtest {
            // Regtest's target accepts about half of all hashes.
            let mut bad = h;
            bad.nonce ^= 1;
            assert_eq!(
                check_pow(&bad, &n.params()),
                Err(HeaderError::BadPow),
                "{n:?}"
            );
        }
        assert_eq!(Header::parse(&h.serialize()), Some(h));
    }
    assert_eq!(
        hash_to_display_hex(&Checkpoint::default_for(Network::Regtest).hash),
        "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    );
}

#[test]
fn target_above_network_limit_is_refused() {
    // Regtest's easy target on a mainnet header.
    let h = genesis(
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
        1296688602,
        0x207fffff,
        2,
    );
    assert_eq!(
        check_pow(&h, &Network::Mainnet.params()),
        Err(HeaderError::BadTarget)
    );
    let mut z = h;
    z.bits = 0x03000000; // zero target
    assert_eq!(
        check_pow(&z, &Network::Regtest.params()),
        Err(HeaderError::BadTarget)
    );
}

#[test]
fn work() {
    // GetBlockProof: 2^256 / (target + 1).
    let t = U256::from_compact(0x1d00ffff).unwrap();
    assert_eq!(U256::work(&t), U256::from_u64(0x1_0001_0001));
    let r = U256::from_compact(0x207fffff).unwrap();
    assert_eq!(U256::work(&r), U256::from_u64(2));
}

#[test]
fn mainnet_block_413567_merkle_proofs() {
    let d = data("block413567_proofs.json");
    let h = Header::parse(&hex(d["header"].as_str().unwrap())).unwrap();
    check_pow(&h, &Network::Mainnet.params()).unwrap();
    for p in d["proofs"].as_array().unwrap() {
        let tx = hex(p["tx"].as_str().unwrap());
        let txid = aegis_check::tx::sha256d(&tx);
        assert_eq!(hash_to_display_hex(&txid), p["txid"].as_str().unwrap());
        let pos = p["pos"].as_u64().unwrap() as u32;
        let branch: Vec<[u8; 32]> = p["merkle"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| hash_from_display_hex(s.as_str().unwrap()).unwrap())
            .collect();
        assert_eq!(
            merkle_root(&txid, pos, &branch),
            Some(h.merkle_root),
            "pos {pos}"
        );
        // The same branch at another position, or with a sibling changed, fails;
        // except that the last transaction of an odd level is paired with
        // itself, so it also proves the empty slot after it. The position is
        // not used for anything else.
        if branch[0] != txid {
            assert_ne!(merkle_root(&txid, pos ^ 1, &branch), Some(h.merkle_root));
        } else {
            assert_eq!(pos as u64, d["tx_count"].as_u64().unwrap() - 1);
        }
        let mut b2 = branch.clone();
        b2[3][0] ^= 1;
        assert_ne!(merkle_root(&txid, pos, &b2), Some(h.merkle_root));
        assert_eq!(merkle_root(&txid, pos | (1 << branch.len()), &branch), None);
    }
}

#[test]
fn default_checkpoints() {
    // Copied from the assumeutxo entries of Bitcoin Core's
    // src/kernel/chainparams.cpp (master, fetched 2026-12-17). Each hash must
    // also meet its network's proof-of-work limit, which a typo almost never does.
    for (n, height, hash) in [
        (
            Network::Mainnet,
            965_000,
            "00000000000000000001595977e6000ce56129f5c9b4073e31ccc30b90b97da9",
        ),
        (
            Network::Testnet4,
            150_000,
            "0000000000d9877342754dea8ec1eb24631517d38e3443c370465ee53a8b7434",
        ),
        (
            Network::Signet,
            320_000,
            "0000000740ae66b284da84387dcfa14d7b1385b0bad482005ba4e770ea6c4b95",
        ),
        (
            Network::Regtest,
            0,
            "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
        ),
    ] {
        let cp = Checkpoint::default_for(n);
        assert_eq!(cp.height, height, "{n:?}");
        assert_eq!(hash_to_display_hex(&cp.hash), hash, "{n:?}");
        assert!(
            U256::from_le_bytes(&cp.hash) <= n.params().pow_limit,
            "{n:?}"
        );
    }
    // Mainnet's hash is far below even the genesis target (difficulty > 10^14).
    let main = Checkpoint::default_for(Network::Mainnet);
    assert!(U256::from_le_bytes(&main.hash) < U256::from_compact(0x1d00ffff).unwrap().shr(46));
}

#[test]
fn be_hex_refuses_non_ascii_without_panicking() {
    use aegis_chain::u256::U256;
    // 64 bytes long, with a 3-byte character across a 16-byte boundary.
    let s = format!("{}€{}", "0".repeat(31), "0".repeat(30));
    assert_eq!(s.len(), 64);
    assert_eq!(U256::from_be_hex(&s), None);
}

#[test]
fn height_zero_and_max_are_errors_not_panics() {
    // Muse review of bbb157f: no ancestor below height 0.
    let p = Network::Mainnet.params();
    let c = Chain(vec![hdr(1269211443, 0x1d00ffff)]);
    let h = hdr(1269212043, 0x1d00ffff);
    assert_eq!(
        check_header(&c, 0, &h, u64::MAX, &p),
        Err(HeaderError::MissingAncestor)
    );
    assert_eq!(
        next_work_required(&c, 0, 0, &p),
        Err(HeaderError::MissingAncestor)
    );
    assert_eq!(
        aegis_chain::header::median_time_past(&c, u64::MAX),
        Err(HeaderError::MissingAncestor)
    );
}

#[test]
fn bip94_timewarp_boundary() {
    // Regtest's trivial proof of work with BIP 94 switched on (Core's
    // -test=bip94), so check_header runs every rule up to the timewarp one.
    let p = Params {
        enforce_bip94: true,
        ..Network::Regtest.params()
    };
    let n = p.interval();
    let t0 = 1_700_000_000u32;
    let mut v: Vec<Header> = (0..n as u32)
        .map(|i| hdr(t0 + i * 600, 0x207fffff))
        .collect();
    for i in 1..v.len() {
        v[i].prev = v[i - 1].hash();
    }
    let c = Chain(v);
    let prev = *c.0.last().unwrap();
    let at = |time: u32| {
        let mut h = hdr(time, 0x207fffff);
        h.prev = prev.hash();
        while check_pow(&h, &p).is_err() {
            h.nonce += 1;
        }
        check_header(&c, n, &h, u64::MAX, &p)
    };
    // The first block of a period may be at most 600 s before its parent.
    assert_eq!(at(prev.time - 600), Ok(()));
    assert_eq!(at(prev.time - 601), Err(HeaderError::TimeWarp));
    // Inside a period only median time past applies.
    let mut h = hdr(prev.time - 601, 0x207fffff);
    h.prev = c.0[n as usize - 2].hash();
    while check_pow(&h, &p).is_err() {
        h.nonce += 1;
    }
    assert_eq!(check_header(&c, n - 1, &h, u64::MAX, &p), Ok(()));
}

#[test]
fn be_hex_refuses_signs() {
    let s = "+000000000000001+000000000000002+000000000000003+000000000000004";
    assert_eq!(s.len(), 64);
    assert_eq!(U256::from_be_hex(s), None);
}
