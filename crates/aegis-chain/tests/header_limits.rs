//! Boundary (`n - 1`, `n`, `n + 1`) and malformed-input tests for `chain.rs`,
//! `header.rs`, and `merkle.rs` covering limits missed by mutation testing.
//!
//! Sources for expected values (never taken from the crate's own output):
//! - Bitcoin Core `src/kernel/chainparams.cpp`, `src/pow.cpp`,
//!   `src/arith_uint256.cpp`, and `src/validation.cpp` (`ContextualCheckBlockHeader`).
//! - Mainnet block 413,567 from `tests/data/block413567_proofs.json`
//!   (extracted from Bitcoin Core `src/bench/data/block413567.raw`).
//! - BIP 34 (signed 32-bit block version), BIP 94 (testnet4 retarget and 600 s
//!   timewarp rule), and BIP 113 (11-block median-time-past strict floor).
//! - Hand arithmetic and independent Python `hashlib.sha256` computations
//!   noted beside each constant.

use aegis_chain::chain::{Checkpoint, HeaderChain, CHUNK, MAX_NEW_HEADERS};
use aegis_chain::header::{
    calculate_next_work, check_header, check_pow, header_work, median_time_past,
    next_work_required, Ancestors, Header, HeaderError, Network, HEADER_LEN, MAX_FUTURE_BLOCK_TIME,
    MAX_TIMEWARP, MTP_SPAN,
};
use aegis_chain::merkle::merkle_root;
use aegis_chain::source::{Error, HistoryItem, Invalid, MerkleProof, Source};
use aegis_chain::u256::U256;
use aegis_chain::{from_hex, hash_from_display_hex, hash_to_display_hex, Hash};

/// Mainnet, Testnet4, Signet, and Regtest genesis coinbase Merkle roots and
/// header fields from Bitcoin Core `src/kernel/chainparams.cpp` (MIT).
const MAINNET_GENESIS_MERKLE: &str =
    "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";
const TESTNET4_GENESIS_MERKLE: &str =
    "7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e";

fn genesis_for(network: Network) -> (Header, &'static str) {
    match network {
        Network::Mainnet => (
            Header {
                version: 1,
                prev: [0; 32],
                merkle_root: hash_from_display_hex(MAINNET_GENESIS_MERKLE).unwrap(),
                time: 1_231_006_505,
                bits: 0x1d00_ffff,
                nonce: 2_083_236_893,
            },
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        ),
        Network::Testnet4 => (
            Header {
                version: 1,
                prev: [0; 32],
                merkle_root: hash_from_display_hex(TESTNET4_GENESIS_MERKLE).unwrap(),
                time: 1_714_777_860,
                bits: 0x1d00_ffff,
                nonce: 393_743_547,
            },
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
        ),
        Network::Signet => (
            Header {
                version: 1,
                prev: [0; 32],
                merkle_root: hash_from_display_hex(MAINNET_GENESIS_MERKLE).unwrap(),
                time: 1_598_918_400,
                bits: 0x1e03_77ae,
                nonce: 52_613_770,
            },
            "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
        ),
        Network::Regtest => (
            Header {
                version: 1,
                prev: [0; 32],
                merkle_root: hash_from_display_hex(MAINNET_GENESIS_MERKLE).unwrap(),
                time: 1_296_688_602,
                bits: 0x207f_ffff,
                nonce: 2,
            },
            "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
        ),
    }
}

/// Deterministic regtest chain of `len` headers (`0 .. len`) starting from
/// Bitcoin Core's regtest genesis block, with 600 s spacing and valid regtest PoW.
fn mined_regtest(len: usize, branch_tag: u8) -> Vec<Header> {
    let params = Network::Regtest.params();
    let (g, _) = genesis_for(Network::Regtest);
    let mut out = Vec::with_capacity(len);
    out.push(g);
    for i in 1..len {
        let mut merkle = [branch_tag; 32];
        merkle[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        let mut h = Header {
            version: 0x2000_0000,
            prev: out[i - 1].hash(),
            merkle_root: merkle,
            time: 1_700_000_000 + 600 * (i as u32),
            bits: 0x207f_ffff,
            nonce: 0,
        };
        while check_pow(&h, &params).is_err() {
            h.nonce += 1;
        }
        out.push(h);
    }
    out
}

/// Extend an existing regtest chain prefix `prefix[..=fork]` up to `tip`
/// inclusive with valid regtest PoW under `branch_tag`.
fn fork_regtest(prefix: &[Header], fork: usize, tip: usize, branch_tag: u8) -> Vec<Header> {
    let params = Network::Regtest.params();
    let mut out = prefix[..=fork].to_vec();
    for i in (fork + 1)..=tip {
        let mut merkle = [branch_tag; 32];
        merkle[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        let mut h = Header {
            version: 0x2000_0000,
            prev: out[i - 1].hash(),
            merkle_root: merkle,
            time: out[i - 1].time + 600,
            bits: 0x207f_ffff,
            nonce: 0,
        };
        while check_pow(&h, &params).is_err() {
            h.nonce += 1;
        }
        out.push(h);
    }
    out
}

/// Build an `AEGISHC1` byte buffer directly from wire fields (`chain.rs` format:
/// 8-byte magic `AEGISHC1`, 1-byte network tag, 8-byte LE checkpoint height,
/// 32-byte checkpoint hash, 8-byte LE base height, 8-byte LE count `n`, followed
/// by raw header bytes).
fn raw_store_bytes(
    magic: &[u8; 8],
    net_byte: u8,
    cp: Checkpoint,
    base: u64,
    n: u64,
    body: &[u8],
) -> Vec<u8> {
    let mut b = Vec::with_capacity(65 + body.len());
    b.extend_from_slice(magic);
    b.push(net_byte);
    b.extend_from_slice(&cp.height.to_le_bytes());
    b.extend_from_slice(&cp.hash);
    b.extend_from_slice(&base.to_le_bytes());
    b.extend_from_slice(&n.to_le_bytes());
    b.extend_from_slice(body);
    b
}

struct ChainVec {
    base: u64,
    hs: Vec<Header>,
    tip_override: Option<(u64, Header)>,
    max_per_call: Option<usize>,
    extra_header: bool,
    header_calls: usize,
}

impl ChainVec {
    fn new(hs: Vec<Header>) -> Self {
        Self {
            base: 0,
            hs,
            tip_override: None,
            max_per_call: None,
            extra_header: false,
            header_calls: 0,
        }
    }

    fn with_base(base: u64, hs: Vec<Header>) -> Self {
        Self {
            base,
            hs,
            tip_override: None,
            max_per_call: None,
            extra_header: false,
            header_calls: 0,
        }
    }
}

impl Source for ChainVec {
    fn tip(&mut self) -> Result<(u64, Header), Error> {
        if let Some(t) = self.tip_override {
            return Ok(t);
        }
        let tip_h = self.base + (self.hs.len() as u64 - 1);
        Ok((tip_h, *self.hs.last().unwrap()))
    }

    fn headers(&mut self, start: u64, count: u32) -> Result<Vec<Header>, Error> {
        self.header_calls += 1;
        let offset = match start.checked_sub(self.base) {
            Some(o) => o as usize,
            None => return Ok(Vec::new()),
        };
        let take = match self.max_per_call {
            Some(cap) => (count as usize).min(cap),
            None => count as usize,
        };
        let mut out: Vec<Header> = self.hs.iter().skip(offset).take(take).copied().collect();
        if self.extra_header {
            if let Some(&first) = self.hs.first() {
                out.push(first);
            }
        }
        Ok(out)
    }

    fn history(&mut self, _: &[u8]) -> Result<Vec<HistoryItem>, Error> {
        Ok(Vec::new())
    }

    fn transaction(&mut self, _: &Hash) -> Result<Vec<u8>, Error> {
        Err(Error::Server("unused".into()))
    }

    fn merkle(&mut self, _: &Hash, _: u64) -> Result<MerkleProof, Error> {
        Err(Error::Server("unused".into()))
    }
}

struct SliceAncestors<'a> {
    base: u64,
    hs: &'a [Header],
}

impl Ancestors for SliceAncestors<'_> {
    fn get(&self, height: u64) -> Option<&Header> {
        height
            .checked_sub(self.base)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| self.hs.get(i))
    }
}

fn sint(time: u32, bits: u32) -> Header {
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
fn header_parse_length_boundaries_and_mainnet_block_413567() {
    // Mainnet block 413,567 header from Bitcoin Core src/bench/data/block413567.raw
    // (`tests/data/block413567_proofs.json`).
    // Unpacked 80-byte little-endian CBlockHeader fields (BIP 34 version 4):
    //   version = 4
    //   time    = 1,464,307,123 (0x57478db3)
    //   bits    = 0x18058436
    //   nonce   = 2,120,202,499 (0x7e5fb903)
    //   sha256d = 0000000000000000025aff8be8a55df8f89c77296db6198f272d6577325d4069
    //   GetBlockProof(0x18058436) = floor(2^256 / (0x058436 * 256^21 + 1))
    //                             = 0x2e681b33e6721c4543
    let raw = from_hex(
        "0400000011cec5c65e00d35b08860e4e47c6f63f522bb1294db542050000000000000000\
         05ce7daa2ab7853686a216e6e40415cfca390c23daff2eaaba16c89f640ca564\
         b38d47573684051803b95f7e",
    )
    .unwrap();
    assert_eq!(raw.len(), HEADER_LEN);

    // Length boundaries around HEADER_LEN = 80: 0, 79 (n - 1), 80 (n), 81 (n + 1).
    assert_eq!(Header::parse(&[]), None);
    assert_eq!(Header::parse(&raw[..HEADER_LEN - 1]), None);
    let h = Header::parse(&raw).expect("exact 80-byte mainnet header");
    let mut over = raw.clone();
    over.push(0);
    assert_eq!(Header::parse(&over), None);

    assert_eq!(h.version, 4);
    assert_eq!(h.time, 1_464_307_123);
    assert_eq!(h.bits, 0x1805_8436);
    assert_eq!(h.nonce, 2_120_202_499);
    assert_eq!(
        hash_to_display_hex(&h.hash()),
        "0000000000000000025aff8be8a55df8f89c77296db6198f272d6577325d4069"
    );
    assert_eq!(h.serialize().as_slice(), raw.as_slice());
    assert_eq!(check_pow(&h, &Network::Mainnet.params()), Ok(()));
    assert_eq!(
        header_work(&h),
        U256::from_be_hex("00000000000000000000000000000000000000000000002e681b33e6721c4543")
            .unwrap()
    );

    // Signed 32-bit nVersion extremes (BIP 34 / BIP 9 top-bit versions) preserve exact bytes.
    for v in [i32::MIN, -1, 1, 2, 3, 4, 0x2000_0000, i32::MAX] {
        let mut hv = h;
        hv.version = v;
        assert_eq!(Header::parse(&hv.serialize()), Some(hv));
    }
}

#[test]
fn pow_target_and_header_work_boundaries() {
    let (mut g_main, _) = genesis_for(Network::Mainnet);
    let (mut g_sig, _) = genesis_for(Network::Signet);
    let (mut g_reg, _) = genesis_for(Network::Regtest);

    // Zero, negative, and >256-bit overflowing compact encodings (Bitcoin Core SetCompact /
    // DeriveTarget): all refused with BadTarget and have zero header_work (GetBlockProof).
    for bad_bits in [
        0x0000_0000, // zero
        0x0300_0000, // zero with size 3
        0x0180_3456, // shifted-to-zero with sign bit set
        0x0181_0000, // negative (-0x01)
        0x0492_3456, // negative (-0x12345600)
        0x2101_0000, // size = 33, word = 0x010000 > 0xffff (257th bit)
        0x2200_0100, // size = 34, word = 0x000100 > 0xff   (257th bit)
        0x2300_0001, // size = 35 > 34                      (257th bit)
    ] {
        g_reg.bits = bad_bits;
        assert_eq!(
            check_pow(&g_reg, &Network::Regtest.params()),
            Err(HeaderError::BadTarget),
            "bits {bad_bits:#010x}"
        );
        assert_eq!(header_work(&g_reg), U256::ZERO, "bits {bad_bits:#010x}");
    }

    // Signet pow_limit = 0x00000377ae << (8 * 27), exact compact 0x1e0377ae:
    // n - 1 = 0x1e0377ad (target < pow_limit), n = 0x1e0377ae (target == pow_limit),
    // n + 1 = 0x1e0377af (target > pow_limit -> BadTarget).
    let sig_p = Network::Signet.params();
    g_sig.bits = 0x1e03_77ae;
    assert_eq!(check_pow(&g_sig, &sig_p), Ok(()));
    g_sig.bits = 0x1e03_77ad;
    // Changing bits changes the 80-byte header hash, so check target acceptance != BadTarget.
    assert_ne!(check_pow(&g_sig, &sig_p), Err(HeaderError::BadTarget));
    g_sig.bits = 0x1e03_77af;
    assert_eq!(check_pow(&g_sig, &sig_p), Err(HeaderError::BadTarget));

    // Mainnet pow_limit = 2^224 - 1, genesis compact 0x1d00ffff:
    // 0x1d00fffe and 0x1d00ffff are <= pow_limit; 0x1d010000 = 2^224 = pow_limit + 1 -> BadTarget.
    let main_p = Network::Mainnet.params();
    g_main.bits = 0x1d00_ffff;
    assert_eq!(check_pow(&g_main, &main_p), Ok(()));
    g_main.bits = 0x1d00_fffe;
    assert_ne!(check_pow(&g_main, &main_p), Err(HeaderError::BadTarget));
    g_main.bits = 0x1d01_0000;
    assert_eq!(check_pow(&g_main, &main_p), Err(HeaderError::BadTarget));

    // Regtest pow_limit = 2^255 - 1, genesis compact 0x207fffff:
    // 0x21008000 = 0x008000 * 256^30 = 2^255 = pow_limit + 1 -> BadTarget.
    let reg_p = Network::Regtest.params();
    let (_, _) = (g_reg, reg_p);
    let (mut g_reg_ok, _) = genesis_for(Network::Regtest);
    assert_eq!(check_pow(&g_reg_ok, &reg_p), Ok(()));
    g_reg_ok.bits = 0x2100_8000;
    assert_eq!(check_pow(&g_reg_ok, &reg_p), Err(HeaderError::BadTarget));
}

#[test]
fn retarget_clamp_pow_limit_and_testnet4_walkback_boundaries() {
    // 1. Mainnet 4x clamp limits around timespan / 4 = 302,400 s and timespan * 4 = 4,838,400 s.
    // Hand arithmetic with base_bits = 0x1c1e8480 (mantissa 0x1e8480 = 2,000,000, shift 256^25):
    //   dt <= 302,400 -> 2,000,000 * 302,400 / 1,209,600 = 500,000 = 0x07a120 -> 0x1c07a120
    //   dt = 302,401  -> floor(2,000,000 * 302,401 / 1,209,600) = 500,001 = 0x07a121 -> 0x1c07a121
    //   dt = 4,838,399 -> floor(2,000,000 * 4,838,399 / 1,209,600) = 7,999,998 = 0x7a11fe -> 0x1c7a11fe
    //   dt >= 4,838,400 -> 2,000,000 * 4,838,400 / 1,209,600 = 8,000,000 = 0x7a1200 -> 0x1c7a1200
    let main_p = Network::Mainnet.params();
    let base_bits = 0x1c1e_8480;
    let t0 = 1_700_000_000u32;
    for (dt, want) in [
        (302_399u32, 0x1c07_a120u32),
        (302_400, 0x1c07_a120),
        (302_401, 0x1c07_a121),
        (4_838_399, 0x1c7a_11fe),
        (4_838_400, 0x1c7a_1200),
        (4_838_401, 0x1c7a_1200),
    ] {
        assert_eq!(
            calculate_next_work(t0 + dt, base_bits, t0, base_bits, &main_p),
            want,
            "dt {dt}"
        );
    }

    // 2. Exact pow_limit ceiling on Signet (pow_limit = 0x0377ae * 256^27, compact 0x1e0377ae).
    // Half of Signet's pow_limit is 0x01bbd7 * 256^27 (0x01bbd7 * 2 = 0x0377ae), compact 0x1e01bbd7:
    //   dt = 2 * 1,209,600 - 1 = 2,419,199 (n - 1): new < pow_limit -> 0x1e0377ad
    //   dt = 2 * 1,209,600     = 2,419,200 (n):     new == pow_limit -> 0x1e0377ae
    //   dt = 2 * 1,209,600 + 1 = 2,419,201 (n + 1): new > pow_limit (clamped) -> 0x1e0377ae
    let sig_p = Network::Signet.params();
    let half_sig = 0x1e01_bbd7;
    assert_eq!(
        calculate_next_work(t0 + 2_419_199, half_sig, t0, half_sig, &sig_p),
        0x1e03_77ad
    );
    assert_eq!(
        calculate_next_work(t0 + 2_419_200, half_sig, t0, half_sig, &sig_p),
        0x1e03_77ae
    );
    assert_eq!(
        calculate_next_work(t0 + 2_419_201, half_sig, t0, half_sig, &sig_p),
        0x1e03_77ae
    );

    // 3. Regtest no_retargeting always preserves last_bits even at 4x timespan.
    let reg_p = Network::Regtest.params();
    assert_eq!(
        calculate_next_work(t0 + 500_000, 0x1d00_d86a, t0, 0x207f_ffff, &reg_p),
        0x1d00_d86a
    );

    // 4. Testnet4 20-minute exception (2 * 600 = 1200 s) at n - 1 (1199), n (1200), n + 1 (1201),
    // and walk-back stopping rules (Bitcoin Core GetNextWorkRequired):
    // - Genesis height 0 carries limit_bits (0x1d00ffff, as real Testnet4 genesis does) while
    //   period-1 start height 2016 carries real_bits (0x1c05a3f4) and 2017..=2018 carry limit_bits:
    //   walk-back from 2019 MUST stop at 2016 and return real_bits, NOT walk down to height 0.
    // - Partial store holding only heights 2008..=2018 (as HeaderChain::init at cp = 2018 holds)
    //   must also stop at 2016 without asking below 2008.
    // - If height 2016 itself carries limit_bits while 2015 carried real_bits, walk-back from
    //   2017 or 2018 MUST stop at the retarget boundary 2016 and return limit_bits.
    let tn4 = Network::Testnet4.params();
    let limit = 0x1d00_ffff;
    let real = 0x1c05_a3f4;
    let mut chain = Vec::with_capacity(2019);
    for i in 0..=2018u32 {
        let bits = if i == 0 || i >= 2017 { limit } else { real };
        chain.push(sint(1_714_777_860 + i * 600, bits));
    }
    let full = SliceAncestors {
        base: 0,
        hs: &chain,
    };
    let last_t = chain[2018].time;
    assert_eq!(
        next_work_required(&full, 2019, last_t + 1199, &tn4),
        Ok(real)
    );
    assert_eq!(
        next_work_required(&full, 2019, last_t + 1200, &tn4),
        Ok(real)
    );
    assert_eq!(
        next_work_required(&full, 2019, last_t + 1201, &tn4),
        Ok(limit)
    );

    let partial = SliceAncestors {
        base: 2008,
        hs: &chain[2008..],
    };
    assert_eq!(
        next_work_required(&partial, 2019, last_t + 600, &tn4),
        Ok(real)
    );

    // Retarget block 2016 itself at limit_bits after 2015 at real_bits: period boundary stops walk-back.
    let mut boundary_limit = chain;
    boundary_limit[2016].bits = limit;
    let bl = SliceAncestors {
        base: 0,
        hs: &boundary_limit,
    };
    assert_eq!(
        next_work_required(&bl, 2017, boundary_limit[2016].time + 600, &tn4),
        Ok(limit)
    );
    assert_eq!(
        next_work_required(&bl, 2018, boundary_limit[2017].time + 600, &tn4),
        Ok(limit)
    );
}

#[test]
fn network_rules_match_bitcoin_core_chainparams() {
    // Bitcoin Core src/kernel/chainparams.cpp: fPowAllowMinDifficultyBlocks, enforce_BIP94
    // (regtest without -test=bip94), fPowNoRetargeting, and timespan / spacing.
    for (net, min_difficulty, bip94, no_retargeting, interval) in [
        (Network::Mainnet, false, false, false, 2016),
        (Network::Testnet4, true, true, false, 2016),
        (Network::Signet, false, false, false, 2016),
        (Network::Regtest, true, false, true, 144),
    ] {
        let p = net.params();
        assert_eq!(p.allow_min_difficulty, min_difficulty, "{net:?}");
        assert_eq!(p.enforce_bip94, bip94, "{net:?}");
        assert_eq!(p.no_retargeting, no_retargeting, "{net:?}");
        assert_eq!(p.interval(), interval, "{net:?}");
    }
}

#[test]
fn check_header_mtp_future_and_bip94_timewarp_boundaries() {
    // Regtest PoW with BIP 94 enabled (Bitcoin Core `-test=bip94`) exercises every rule in
    // check_header: link, bits, PoW, BIP 113 strict MTP floor, BIP 94 600 s timewarp at
    // retarget height 144, and 7200 s future-time limit.
    let mut p = Network::Regtest.params();
    p.enforce_bip94 = true;
    let interval = p.interval() as usize; // 144 on regtest
    assert_eq!(interval, 144);
    assert_eq!(MTP_SPAN, 11);
    assert_eq!(MAX_TIMEWARP, 600);
    assert_eq!(MAX_FUTURE_BLOCK_TIME, 7_200);

    let hs = mined_regtest(interval, 0x11);
    let anc = SliceAncestors { base: 0, hs: &hs };

    // Last 11 blocks ending at 143 are heights 133..=143 with timestamps 1_700_000_000 + 600 * h;
    // the median (6th of 11, height 138) is 1_700_000_000 + 600 * 138 = 1_700_082_800.
    let want_mtp = 1_700_000_000 + 600 * 138;
    assert_eq!(median_time_past(&anc, 143), Ok(want_mtp));
    let prev = hs[143];
    assert_eq!(prev.time, 1_700_000_000 + 600 * 143); // 1_700_085_800

    let mine_child = |parent: &Header, time: u32| {
        let mut h = Header {
            version: 0x2000_0000,
            prev: parent.hash(),
            merkle_root: [0x22; 32],
            time,
            bits: 0x207f_ffff,
            nonce: 0,
        };
        while check_pow(&h, &p).is_err() {
            h.nonce += 1;
        }
        h
    };

    // 1. BIP 113 MTP boundary at non-retarget height 143 (parent = hs[142], MTP(142) = hs[137].time):
    //    n - 1 (mtp - 1) -> TimeTooOld, n (mtp) -> TimeTooOld, n + 1 (mtp + 1) -> Ok.
    let mtp_142 = 1_700_000_000 + 600 * 137;
    assert_eq!(median_time_past(&anc, 142), Ok(mtp_142));
    for (t, want) in [
        (mtp_142 - 1, Err(HeaderError::TimeTooOld)),
        (mtp_142, Err(HeaderError::TimeTooOld)),
        (mtp_142 + 1, Ok(())),
    ] {
        let cand = mine_child(&hs[142], t);
        assert_eq!(check_header(&anc, 143, &cand, u64::MAX, &p), want, "t={t}");
    }

    // 2. BIP 94 timewarp boundary at retarget height 144 (prev.time - 600 = 1_700_085_200 > want_mtp):
    //    prev.time - 601 (n - 1) -> TimeWarp
    //    prev.time - 600 (n)     -> Ok
    //    prev.time - 599 (n + 1) -> Ok
    assert_eq!(
        check_header(&anc, 144, &mine_child(&prev, prev.time - 601), u64::MAX, &p),
        Err(HeaderError::TimeWarp)
    );
    assert_eq!(
        check_header(&anc, 144, &mine_child(&prev, prev.time - 600), u64::MAX, &p),
        Ok(())
    );
    assert_eq!(
        check_header(&anc, 144, &mine_child(&prev, prev.time - 599), u64::MAX, &p),
        Ok(())
    );

    // 3. MAX_FUTURE_BLOCK_TIME = 7,200 s boundary around phone clock `now`:
    //    now + 7,199 (n - 1) -> Ok
    //    now + 7,200 (n)     -> Ok
    //    now + 7,201 (n + 1) -> TimeTooNew
    let now = prev.time as u64;
    assert_eq!(
        check_header(&anc, 144, &mine_child(&prev, (now + 7_199) as u32), now, &p),
        Ok(())
    );
    assert_eq!(
        check_header(&anc, 144, &mine_child(&prev, (now + 7_200) as u32), now, &p),
        Ok(())
    );
    assert_eq!(
        check_header(&anc, 144, &mine_child(&prev, (now + 7_201) as u32), now, &p),
        Err(HeaderError::TimeTooNew)
    );

    // 4. Malformed prev link and wrong bits at height 144.
    let mut bad_link = mine_child(&prev, prev.time + 600);
    bad_link.prev[0] ^= 1;
    assert_eq!(
        check_header(&anc, 144, &bad_link, u64::MAX, &p),
        Err(HeaderError::BadLink)
    );
    let mut bad_bits = mine_child(&prev, prev.time + 600);
    bad_bits.bits = 0x1d00_ffff;
    assert_eq!(
        check_header(&anc, 144, &bad_bits, u64::MAX, &p),
        Err(HeaderError::BadBits)
    );
}

#[test]
fn merkle_root_depth_and_position_boundaries() {
    // Independent expected values computed in Python 3 (`hashlib.sha256`):
    //   txid = bytes(range(1, 33))
    //   branch32 = [bytes([(i + 1) * 7 & 0xff] * 32) for i in range(32)]
    //   def root(pos, br):
    //       cur = txid
    //       for i, s in enumerate(br):
    //           cur = sha256d(s + cur) if (pos >> i) & 1 else sha256d(cur + s)
    //       return cur.hex()
    let txid: Hash = core::array::from_fn(|i| (i + 1) as u8);
    let branch32: Vec<Hash> = (0..32)
        .map(|i| [(((i + 1) * 7) & 0xff) as u8; 32])
        .collect();

    // Depth 0 (single-transaction block): pos = 0 -> coinbase txid, pos = 1 -> refused.
    assert_eq!(merkle_root(&txid, 0, &[]), Some(txid));
    assert_eq!(merkle_root(&txid, 1, &[]), None);

    // Depth 31 (n - 1 of max branch length 32):
    // pos = 2^31 - 1 (0x7fff_ffff) fits 31 bits; pos = 2^31 (0x8000_0000) is refused.
    let want_31_max: Hash =
        from_hex("17069305b44dfcfdf9136778083fa395048daa26fbe3f296f2110dccb8d2799b")
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(
        merkle_root(&txid, (1u32 << 31) - 1, &branch32[..31]),
        Some(want_31_max)
    );
    assert_eq!(merkle_root(&txid, 1u32 << 31, &branch32[..31]), None);

    // Depth 32 (n = max branch length 32): all u32 positions 0 ..= u32::MAX are valid.
    let want_32_zero: Hash =
        from_hex("7db7bc53f5a2f944b844f9e34b93530e8c57842c89a530f56f20ab25e5f5e508")
            .unwrap()
            .try_into()
            .unwrap();
    let want_32_max: Hash =
        from_hex("cb5d63a6716ff6abc1b07ecddfd421a6e777296d98da6e4233342be6abcdae3f")
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(merkle_root(&txid, 0, &branch32), Some(want_32_zero));
    assert_eq!(merkle_root(&txid, u32::MAX, &branch32), Some(want_32_max));

    // Depth 33 (n + 1, malformed): refused for every pos without shifting u32 by 32.
    let mut branch33 = branch32;
    branch33.push([0xaa; 32]);
    assert_eq!(merkle_root(&txid, 0, &branch33), None);
    assert_eq!(merkle_root(&txid, u32::MAX, &branch33), None);
}

#[test]
fn checkpoint_and_init_start_height_boundaries() {
    let reg_hash = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
    // Checkpoint::new height limit at u64::MAX: u64::MAX - 1 accepted, u64::MAX refused.
    assert!(Checkpoint::new(u64::MAX - 1, reg_hash).is_some());
    assert_eq!(Checkpoint::new(u64::MAX, reg_hash), None);
    // Malformed display hex: odd/short/long/non-hex refused.
    assert_eq!(Checkpoint::new(0, &reg_hash[..63]), None);
    assert_eq!(Checkpoint::new(0, &format!("{reg_hash}0")), None);
    assert_eq!(Checkpoint::new(0, &format!("{reg_hash}00")), None);
    assert_eq!(
        Checkpoint::new(
            0,
            "zz9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
        ),
        None
    );

    // HeaderChain::init start height:
    //   base = min(cp.height - cp.height % interval, cp.height.saturating_sub(MTP_SPAN - 1))
    // On Regtest (interval = 144, MTP_SPAN - 1 = 10), around the first retarget height 144
    // and the crossover cp.height % 144 in {9, 10, 11}:
    //   cp = 0   -> min(0, 0)     = 0   (1 header)
    //   cp = 9   -> min(0, 0)     = 0   (10 headers 0..=9)
    //   cp = 10  -> min(0, 0)     = 0   (11 headers 0..=10)
    //   cp = 11  -> min(0, 1)     = 0   (12 headers 0..=11)
    //   cp = 144 -> min(144, 134) = 134 (11 headers 134..=144; MTP branch < retarget branch)
    //   cp = 153 -> min(144, 143) = 143 (n - 1 of crossover: 143 < 144, 11 headers)
    //   cp = 154 -> min(144, 144) = 144 (n     of crossover: 144 == 144, 11 headers)
    //   cp = 155 -> min(144, 145) = 144 (n + 1 of crossover: 144 < 145, 12 headers)
    let hs = mined_regtest(160, 0x33);
    for (cp_h, want_base) in [
        (0u64, 0u64),
        (9, 0),
        (10, 0),
        (11, 0),
        (144, 134),
        (153, 143),
        (154, 144),
        (155, 144),
    ] {
        let cp = Checkpoint {
            height: cp_h,
            hash: hs[cp_h as usize].hash(),
        };
        let mut src = ChainVec::new(hs.clone());
        let c = HeaderChain::init(&mut src, Network::Regtest, cp).unwrap();
        assert_eq!(c.base(), want_base, "cp_h={cp_h}");
        assert_eq!(c.tip_height(), cp_h, "cp_h={cp_h}");
        assert_eq!(c.tip_hash(), cp.hash, "cp_h={cp_h}");
        assert_eq!(c.header_at(want_base), Some(&hs[want_base as usize]));
        if want_base > 0 {
            assert_eq!(c.header_at(want_base - 1), None, "cp_h={cp_h}");
        }
        // Median of strictly increasing 600 s timestamps over 11 blocks ending at cp_h >= 10
        // is the timestamp 5 blocks below cp_h (hand arithmetic: index 5 of 0..=10).
        if cp_h >= 10 {
            assert_eq!(c.tip_mtp(), hs[(cp_h - 5) as usize].time, "cp_h={cp_h}");
        }
    }

    // Raw Checkpoint { height: u64::MAX, .. } passed to HeaderChain::init is refused cleanly.
    let mut src = ChainVec::new(hs.clone());
    assert!(matches!(
        HeaderChain::init(
            &mut src,
            Network::Regtest,
            Checkpoint {
                height: u64::MAX,
                hash: [0; 32],
            }
        ),
        Err(Error::Protocol(_))
    ));

    // Wrong checkpoint hash and broken pre-checkpoint link are refused with CheckpointMismatch;
    // oversized header reply is refused with Protocol.
    let bad_cp = Checkpoint {
        height: 144,
        hash: hs[143].hash(),
    };
    assert_eq!(
        HeaderChain::init(&mut ChainVec::new(hs.clone()), Network::Regtest, bad_cp),
        Err(Error::Invalid(Invalid::CheckpointMismatch))
    );
    let mut broken = hs.clone();
    broken[140].nonce ^= 1;
    let cp_144 = Checkpoint {
        height: 144,
        hash: broken[144].hash(),
    };
    assert_eq!(
        HeaderChain::init(&mut ChainVec::new(broken), Network::Regtest, cp_144),
        Err(Error::Invalid(Invalid::CheckpointMismatch))
    );
    let mut over_src = ChainVec::new(hs.clone());
    over_src.extra_header = true;
    assert!(matches!(
        HeaderChain::init(
            &mut over_src,
            Network::Regtest,
            Checkpoint {
                height: 144,
                hash: hs[144].hash(),
            }
        ),
        Err(Error::Protocol(_))
    ));
}

#[test]
fn adopt_prefix_guards_and_slice_length() {
    // Chain 0..=410 on Regtest; cp_300 gives initial base = 300 - (300 % 144) = 288.
    let hs = mined_regtest(411, 0x44);
    let cp_300 = Checkpoint {
        height: 300,
        hash: hs[300].hash(),
    };
    let fresh =
        || HeaderChain::init(&mut ChainVec::new(hs.clone()), Network::Regtest, cp_300).unwrap();
    let base0 = fresh().base();
    assert_eq!(base0, 288);

    // 1. Boundary around self.base = 288:
    //    - other.base == 288 (n: equal base) -> no-op
    //    - other.base == 287 (n - 1: 1 header deeper) -> adopts exactly 1 header, tip stays 300
    //    - other.base == 288 when self.base == 287 (n + 1: shallower other) -> no-op
    let mut c = fresh();
    let same_base = fresh();
    c.adopt_prefix(&same_base);
    assert_eq!(c.base(), 288);
    assert_eq!(c.tip_height(), 300);

    let mut one_deeper = fresh();
    one_deeper
        .backfill(&mut ChainVec::new(hs.clone()), 287)
        .unwrap();
    assert_eq!(one_deeper.base(), 287);
    c.adopt_prefix(&one_deeper);
    assert_eq!(c.base(), 287);
    assert_eq!(c.tip_height(), 300);
    assert_eq!(c.hash_at(287), Some(hs[287].hash()));
    assert_eq!(c.hash_at(300), Some(hs[300].hash()));

    let before_shallower = c.clone();
    c.adopt_prefix(&same_base);
    assert_eq!(c, before_shallower);

    // 2. Deep prefixes at other.base = 100 and other.base = 0 preserve every header 0..=300
    //    (verifying exact slice length self.base - other.base, not division, and 0 divisor safety).
    for target in [100u64, 0] {
        let mut deep = fresh();
        deep.backfill(&mut ChainVec::new(hs.clone()), target)
            .unwrap();
        let mut dst = fresh();
        dst.adopt_prefix(&deep);
        assert_eq!(dst.base(), target);
        assert_eq!(dst.tip_height(), 300);
        assert_eq!(
            dst.encode().len(),
            65 + ((300 - target + 1) as usize) * HEADER_LEN
        );
        for h in [target, 287, 288, 300] {
            assert_eq!(dst.hash_at(h), Some(hs[h as usize].hash()));
        }
        assert_eq!(
            HeaderChain::decode(&dst.encode(), Network::Regtest, cp_300).unwrap(),
            dst
        );
    }

    // 3. Isolate `other.network != self.network`: same checkpoint (300, hs[300].hash())
    //    and same linked headers (Signet interval 2016 starts at base 0 < 288), differing
    //    ONLY in network.
    let wrong_net =
        HeaderChain::init(&mut ChainVec::new(hs.clone()), Network::Signet, cp_300).unwrap();
    assert_eq!(wrong_net.checkpoint(), cp_300);
    assert_eq!(wrong_net.base(), 0);
    assert_eq!(wrong_net.hash_at(288), Some(hs[288].hash()));
    let mut dst = fresh();
    let expected = dst.clone();
    dst.adopt_prefix(&wrong_net);
    assert_eq!(dst, expected);

    // 4. Isolate `other.checkpoint != self.checkpoint`: same network (Regtest) and same
    //    underlying chain `hs` backfilled to 100 (so other.hash_at(288) == Some(hs[288].hash())
    //    and other.base < 288), differing ONLY in checkpoint height (400 vs 300).
    let cp_400 = Checkpoint {
        height: 400,
        hash: hs[400].hash(),
    };
    let mut wrong_cp =
        HeaderChain::init(&mut ChainVec::new(hs.clone()), Network::Regtest, cp_400).unwrap();
    wrong_cp
        .backfill(&mut ChainVec::new(hs.clone()), 100)
        .unwrap();
    assert_eq!(wrong_cp.network(), Network::Regtest);
    assert_eq!(wrong_cp.base(), 100);
    assert_eq!(wrong_cp.hash_at(288), Some(hs[288].hash()));
    dst.adopt_prefix(&wrong_cp);
    assert_eq!(dst, expected);
}

#[test]
fn sync_and_backfill_limits_tip_mismatch_and_nonzero_base_reorg() {
    assert_eq!(CHUNK, 2016);
    assert_eq!(MAX_NEW_HEADERS, 105_120);

    // Non-zero base chain: cp = 200 on Regtest -> base = 200 - (200 % 144) = 144.
    let branch_a = mined_regtest(210, 0x55);
    let cp = Checkpoint {
        height: 200,
        hash: branch_a[200].hash(),
    };
    let now = branch_a[209].time as u64;
    let init_200 = || {
        HeaderChain::init(
            &mut ChainVec::new(branch_a[..=200].to_vec()),
            Network::Regtest,
            cp,
        )
        .unwrap()
    };
    assert_eq!(init_200().base(), 144);

    // 1. backfill_at_most boundaries around needed count (144 - 100 = 44 headers):
    //    max = 43 (n - 1) -> TooManyHeaders with base at 101;
    //    max = 44 (n)     -> Ok with base at 100;
    //    max = 45 (n + 1) -> Ok with base at 100;
    //    height == base and height == base + 1 -> Ok with 0 header requests.
    let mut bf = init_200();
    assert_eq!(
        bf.backfill_at_most(&mut ChainVec::new(branch_a.clone()), 100, 43),
        Err(Error::TooManyHeaders)
    );
    assert_eq!(bf.base(), 101);
    let mut bf_exact = init_200();
    assert_eq!(
        bf_exact.backfill_at_most(&mut ChainVec::new(branch_a.clone()), 100, 44),
        Ok(())
    );
    assert_eq!(bf_exact.base(), 100);
    let mut bf_over = init_200();
    assert_eq!(
        bf_over.backfill_at_most(&mut ChainVec::new(branch_a.clone()), 100, 45),
        Ok(())
    );
    assert_eq!(bf_over.base(), 100);
    let mut noop_src = ChainVec::new(branch_a.clone());
    assert_eq!(bf_exact.backfill(&mut noop_src, 100), Ok(()));
    assert_eq!(bf_exact.backfill(&mut noop_src, 101), Ok(()));
    assert_eq!(noop_src.header_calls, 0);

    // 2. sync_at_most pure-extension max boundary (tip = 200 -> srv_height = 205, delta = 5):
    //    max = 3 (delta = max + 2) and max = 4 (n - 1) -> TooManyHeaders with 0 header calls;
    //    max = 5 (n)     -> Ok, tip becomes 205;
    //    max = 6 (n + 1) -> Ok, tip becomes 205.
    for max in [3u64, 4] {
        let mut c = init_200();
        let mut src = ChainVec::new(branch_a[..=205].to_vec());
        assert_eq!(
            c.sync_at_most(&mut src, now, max),
            Err(Error::TooManyHeaders)
        );
        assert_eq!(
            src.header_calls, 0,
            "early cap must stop before querying headers"
        );
        assert_eq!(c.tip_height(), 200);
    }
    for max in [5u64, 6] {
        let mut c = init_200();
        let mut src = ChainVec::new(branch_a[..=205].to_vec());
        let tip = c.sync_at_most(&mut src, now, max).unwrap();
        assert_eq!(tip, branch_a[205]);
        assert_eq!(c.tip_height(), 205);
    }

    // 3. Server height below checkpoint (cp - 1 = 199) -> NotMoreWork;
    //    server on held chain (srv_height <= tip, new is empty) with honest tip -> Ok;
    //    server on held chain (new is empty) whose announced tip header disagrees with
    //    held hash_at(srv_height) -> TipMismatch.
    let mut synced = init_200();
    synced
        .sync(&mut ChainVec::new(branch_a[..=203].to_vec()), now)
        .unwrap();
    assert_eq!(synced.tip_height(), 203);

    let mut below_cp = ChainVec::new(branch_a[..=199].to_vec());
    assert_eq!(
        synced.sync(&mut below_cp, now),
        Err(Error::Invalid(Invalid::NotMoreWork))
    );

    // Honest lagging server at height 201 (< tip 203): returns announced header, keeps tip 203.
    let mut lagging_ok = ChainVec::new(branch_a[..=201].to_vec());
    assert_eq!(synced.sync(&mut lagging_ok, now), Ok(branch_a[201]));
    assert_eq!(synced.tip_height(), 203);

    // Lying tip announcement when new is empty (both at srv_height == tip 203 and at 201 < 203):
    for h in [200u64, 201, 203] {
        let mut lying = ChainVec::new(branch_a[..=(h as usize)].to_vec());
        lying.tip_override = Some((h, branch_a[204])); // wrong header for height h
        let before = synced.clone();
        assert_eq!(
            synced.sync(&mut lying, now),
            Err(Error::Invalid(Invalid::TipMismatch)),
            "srv_height={h}"
        );
        assert_eq!(synced, before);
    }

    // The early cap also holds from a tip above the checkpoint, where looking for the fork
    // would ask for a header: tip 203, srv_height = 208, delta = 5 > max = 4.
    let mut far = ChainVec::new(branch_a[..=208].to_vec());
    assert_eq!(
        synced.sync_at_most(&mut far, now, 4),
        Err(Error::TooManyHeaders)
    );
    assert_eq!(far.header_calls, 0);

    // One-block reorg (fork = tip - 1 = 202): equal work (2 == 2) keeps the held header.
    let one_block = fork_regtest(&branch_a, 202, 203, 0x77);
    let before = synced.clone();
    assert_eq!(
        synced.sync(&mut ChainVec::new(one_block), now),
        Err(Error::Invalid(Invalid::NotMoreWork))
    );
    assert_eq!(synced, before);

    // 4. Reorg work comparison and truncation with non-zero self.base = 144:
    //    Held chain `synced` is at tip 203 (2 blocks above fork = 201, each regtest block has
    //    work 2, so replaced suffix 202..=203 has total work 4).
    //    - Shorter fork 202 (work 2 < 4, n - 1)       -> NotMoreWork, held chain intact
    //    - Equal-work fork 202..=203 (work 4 == 4, n) -> NotMoreWork, held chain intact
    //    - Heavier fork 202..=204 (work 6 > 4, n + 1) -> adopted, old 202..=203 truncated,
    //      tip_height == 204 and stored header count == 204 - 144 + 1 = 61.
    let fork_branch = fork_regtest(&branch_a, 201, 205, 0x99);
    for end in [202usize, 203] {
        let before = synced.clone();
        let mut src = ChainVec::new(fork_branch[..=end].to_vec());
        assert_eq!(
            synced.sync(&mut src, now),
            Err(Error::Invalid(Invalid::NotMoreWork)),
            "fork tip {end}"
        );
        assert_eq!(synced, before);
    }

    // Reorg max boundary when srv_height - tip <= max passes early check:
    // held tip = 203, fork = 201, srv_height = 204 -> 3 new headers (202..=204):
    // max = 2 (n - 1) -> TooManyHeaders; max = 3 (n) -> Ok, tip = 204.
    assert_eq!(
        synced.sync_at_most(&mut ChainVec::new(fork_branch[..=204].to_vec()), now, 2),
        Err(Error::TooManyHeaders)
    );
    assert_eq!(synced.tip_height(), 203);

    let adopted_tip = synced
        .sync_at_most(&mut ChainVec::new(fork_branch[..=204].to_vec()), now, 3)
        .unwrap();
    assert_eq!(adopted_tip, fork_branch[204]);
    assert_eq!(synced.tip_height(), 204);
    assert_eq!(synced.base(), 144);
    assert_eq!(synced.encode().len(), 65 + 61 * HEADER_LEN);
    for h in 202..=204u64 {
        assert_eq!(synced.hash_at(h), Some(fork_branch[h as usize].hash()));
    }

    // Fork at cp + 1 = 201 whose prev does not match cp (200) -> ReorgBelowCheckpoint.
    let alt_below_cp = fork_regtest(&branch_a, 199, 205, 0xcc);
    assert_eq!(
        synced.sync(&mut ChainVec::new(alt_below_cp), now),
        Err(Error::Invalid(Invalid::ReorgBelowCheckpoint))
    );
}

#[test]
fn encode_and_decode_all_networks_framing_and_checkpoint_limits() {
    // 1. Round-trip encode/decode across all four public Network variants (tags 0, 1, 2, 3)
    //    using Bitcoin Core's four real genesis blocks at cp.height = 0.
    let all_nets = [
        (Network::Mainnet, 0u8),
        (Network::Testnet4, 1),
        (Network::Signet, 2),
        (Network::Regtest, 3),
    ];
    for &(net, want_tag) in &all_nets {
        let (g, want_hex) = genesis_for(net);
        assert_eq!(hash_to_display_hex(&g.hash()), want_hex);
        let cp = Checkpoint {
            height: 0,
            hash: g.hash(),
        };
        let c = HeaderChain::init(&mut ChainVec::new(vec![g]), net, cp).unwrap();
        let bytes = c.encode();
        assert_eq!(&bytes[..8], b"AEGISHC1");
        assert_eq!(bytes[8], want_tag);
        assert_eq!(HeaderChain::decode(&bytes, net, cp).unwrap(), c);

        // Wrong expected Network or unknown network tag (4, 255) is refused.
        for &(other_net, _) in &all_nets {
            if other_net != net {
                assert!(matches!(
                    HeaderChain::decode(&bytes, other_net, cp),
                    Err(Error::Store(_))
                ));
            }
        }
        for bad_tag in [4u8, 255] {
            let mut bad = bytes.clone();
            bad[8] = bad_tag;
            assert!(matches!(
                HeaderChain::decode(&bad, net, cp),
                Err(Error::Store(_))
            ));
        }
    }

    // 2. Framing, magic, count `n`, body-length, and `base + n` overflow limits.
    let hs = mined_regtest(360, 0x66);
    let cp_0 = Checkpoint {
        height: 0,
        hash: hs[0].hash(),
    };
    let h0_bytes = hs[0].serialize();
    let mut h01_bytes = Vec::from(h0_bytes);
    h01_bytes.extend_from_slice(&hs[1].serialize());

    // Prefix < 65 bytes (64 bytes = n - 1 of 65-byte fixed store header) and bad magic.
    let valid_0 = HeaderChain::init(&mut ChainVec::new(vec![hs[0]]), Network::Regtest, cp_0)
        .unwrap()
        .encode();
    assert!(matches!(
        HeaderChain::decode(&valid_0[..64], Network::Regtest, cp_0),
        Err(Error::Store(_))
    ));
    let bad_magic = raw_store_bytes(b"AEGISHC2", 3, cp_0, 0, 1, &h0_bytes);
    assert!(matches!(
        HeaderChain::decode(&bad_magic, Network::Regtest, cp_0),
        Err(Error::Store(_))
    ));

    // n == 0 (with 0 or 80 body bytes) and body.len() != n * 80 (n = 1 with 79, 81, or 160
    // valid header bytes; n = 2 with 80 valid header bytes) must all be refused.
    for (n, body) in [
        (0u64, &[][..]),
        (0, &h0_bytes[..]),
        (1, &h0_bytes[..79]),
        (1, &h01_bytes[..81]),
        (1, &h01_bytes[..160]),
        (2, &h0_bytes[..]),
    ] {
        let raw = raw_store_bytes(b"AEGISHC1", 3, cp_0, 0, n, body);
        assert!(
            matches!(
                HeaderChain::decode(&raw, Network::Regtest, cp_0),
                Err(Error::Store(_))
            ),
            "n={n}, body_len={}",
            body.len()
        );
    }

    // `base.checked_add(n)` boundary at u64::MAX on Regtest (interval = 144):
    // Hand arithmetic: 2^64 = (2^4)^16 = 16^16; 16^2 = 256 = 144 + 112, 112^2 = 12,544 = 87*144 + 16,
    // so 2^64 ≡ 16 (mod 144), u64::MAX ≡ 15 (mod 144), and cp_h = u64::MAX - 1 ≡ 14 (mod 144).
    // Hence need = min((u64::MAX - 1) - 14, (u64::MAX - 1) - 10) = u64::MAX - 15.
    // With base = u64::MAX - 15:
    //   n = 15 -> base + n == u64::MAX (fits, tip = u64::MAX - 1 == cp_h) -> Ok
    //   n = 16 -> base + n == u64::MAX + 1 (overflows u64)                -> Err(Store)
    let high_base = u64::MAX - 15;
    let high_cp = Checkpoint {
        height: u64::MAX - 1,
        hash: hs[14].hash(),
    };
    let body_15: Vec<u8> = hs[..15].iter().flat_map(Header::serialize).collect();
    let ok_max = raw_store_bytes(b"AEGISHC1", 3, high_cp, high_base, 15, &body_15);
    let dec_max = HeaderChain::decode(&ok_max, Network::Regtest, high_cp).unwrap();
    assert_eq!(dec_max.base(), high_base);
    assert_eq!(dec_max.tip_height(), u64::MAX - 1);

    let body_16: Vec<u8> = hs[..16].iter().flat_map(Header::serialize).collect();
    let over_max = raw_store_bytes(b"AEGISHC1", 3, high_cp, high_base, 16, &body_16);
    assert!(matches!(
        HeaderChain::decode(&over_max, Network::Regtest, high_cp),
        Err(Error::Store(_))
    ));

    // 3. `need = min(cp.height - cp.height % interval, cp.height.saturating_sub(MTP_SPAN - 1))`
    //    at base = need - 1, need, and need + 1 in both regimes, plus unsynced (tip == cp.height)
    //    and synced (tip > cp.height) stores:
    //    - Retarget-dominated: cp.height = 350 -> 350 - (350 % 144) = 288 < 340 -> need = 288.
    //    - MTP-dominated:      cp.height = 144 -> min(144, 134)                 -> need = 134.
    for (cp_h, need) in [(350usize, 288usize), (144, 134)] {
        let cp = Checkpoint {
            height: cp_h as u64,
            hash: hs[cp_h].hash(),
        };
        // Unsynced store (base == need, tip == cp.height) and backfilled store (base == need - 1).
        let mut c = HeaderChain::init(
            &mut ChainVec::with_base(0, hs[..=cp_h].to_vec()),
            Network::Regtest,
            cp,
        )
        .unwrap();
        assert_eq!(c.base(), need as u64);
        assert_eq!(c.tip_height(), cp_h as u64);
        assert_eq!(
            HeaderChain::decode(&c.encode(), Network::Regtest, cp).unwrap(),
            c
        );

        c.backfill(&mut ChainVec::new(hs.clone()), (need - 1) as u64)
            .unwrap();
        assert_eq!(c.base(), (need - 1) as u64);
        assert_eq!(
            HeaderChain::decode(&c.encode(), Network::Regtest, cp).unwrap(),
            c
        );

        // Synced store above checkpoint (tip == cp_h + 2 > cp_h) also round-trips.
        let mut c_synced = c.clone();
        c_synced
            .sync(
                &mut ChainVec::new(hs[..=(cp_h + 2)].to_vec()),
                hs[cp_h + 2].time as u64,
            )
            .unwrap();
        assert_eq!(
            HeaderChain::decode(&c_synced.encode(), Network::Regtest, cp).unwrap(),
            c_synced
        );

        // base = need + 1 (one header too few below checkpoint) -> refused.
        let short_slice = &hs[(need + 1)..=cp_h];
        let short_body: Vec<u8> = short_slice.iter().flat_map(Header::serialize).collect();
        let too_high_base = raw_store_bytes(
            b"AEGISHC1",
            3,
            cp,
            (need + 1) as u64,
            short_slice.len() as u64,
            &short_body,
        );
        assert!(
            matches!(
                HeaderChain::decode(&too_high_base, Network::Regtest, cp),
                Err(Error::Store(_))
            ),
            "cp_h={cp_h}, base=need+1"
        );

        // tip = cp_h - 1 (checkpoint missing above tip) -> refused.
        let below_tip_slice = &hs[need..cp_h];
        let below_tip_body: Vec<u8> = below_tip_slice.iter().flat_map(Header::serialize).collect();
        let cp_above_tip = raw_store_bytes(
            b"AEGISHC1",
            3,
            cp,
            need as u64,
            below_tip_slice.len() as u64,
            &below_tip_body,
        );
        assert!(matches!(
            HeaderChain::decode(&cp_above_tip, Network::Regtest, cp),
            Err(Error::Store(_))
        ));

        // Tampered header AT cp.height (chain.hash_at(cp.height) != Some(cp.hash) when tip == cp_h):
        let mut bad_pin_headers = hs[need..=cp_h].to_vec();
        bad_pin_headers.last_mut().unwrap().nonce ^= 1;
        let bad_pin_body: Vec<u8> = bad_pin_headers.iter().flat_map(Header::serialize).collect();
        let bad_pin = raw_store_bytes(
            b"AEGISHC1",
            3,
            cp,
            need as u64,
            bad_pin_headers.len() as u64,
            &bad_pin_body,
        );
        assert!(matches!(
            HeaderChain::decode(&bad_pin, Network::Regtest, cp),
            Err(Error::Store(_))
        ));

        // Tampered header BELOW cp.height (broken pre-checkpoint hash link), at every height
        // from the lowest held to the checkpoint's parent:
        for i in 0..cp_h - need {
            let mut bad_pre_headers = hs[need..=cp_h].to_vec();
            bad_pre_headers[i].nonce ^= 1;
            let bad_pre_body: Vec<u8> =
                bad_pre_headers.iter().flat_map(Header::serialize).collect();
            let bad_pre = raw_store_bytes(
                b"AEGISHC1",
                3,
                cp,
                need as u64,
                bad_pre_headers.len() as u64,
                &bad_pre_body,
            );
            assert!(
                matches!(
                    HeaderChain::decode(&bad_pre, Network::Regtest, cp),
                    Err(Error::Store(_))
                ),
                "cp_h={cp_h}, tampered height {}",
                need + i
            );
        }

        // Tampered header ABOVE cp.height (fails post-checkpoint check_header rule):
        let mut bad_post_bits = c_synced.encode();
        let last_bits_offset = bad_post_bits.len() - 8;
        bad_post_bits[last_bits_offset..last_bits_offset + 4]
            .copy_from_slice(&0x1d00_ffffu32.to_le_bytes());
        assert!(matches!(
            HeaderChain::decode(&bad_post_bits, Network::Regtest, cp),
            Err(Error::Store(_))
        ));
    }
}
