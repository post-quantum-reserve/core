//! Rust↔Lean differential test for the Wave 2 Tier-1 wire codecs
//! (#87).
//!
//! Every vector in `vectors/codec_vectors.json` is emitted by the
//! Lean exporter `lean/wire-codec/ExportVectors.lean` from the proved
//! codecs (spec v5.2 on `main`, merged #115). Valid vectors must
//! decode and re-encode byte-for-byte, and every `digest` field must
//! recompute as SHA3-256 of the vector bytes (a test-only Keccak
//! implementation below, so the crate stays zero-dependency).
//! Invalid vectors must be rejected with the named error class.
//! Runs in debug and `--release` (G3).

use core_types::codec::{
    amounts_digest_preimage, block_id_preimage, input_ages_digest_preimage,
    locking_digest_preimage, locking_digests_preimage, outputs_digest_preimage,
    prevouts_digest_preimage, single_sig_locking_preimage, tx_merkle_root, tx_merkle_root_preimage,
    txid, txid_preimage, witness_commitment_root, witness_commitment_root_preimage, witness_hash,
    witness_hash_preimage, write_compact_size, wtxid, wtxid_preimage, BaseTx, Block, BlockHeader,
    CodecError, Cursor, InputWitness, SchemeId, SighashPreimage, SpendDigests, Transaction, TxIn,
    TxOut, TxWitness, BLOCK_ID_DOMAIN, INPUT_WITNESS_LEN, LOCKING_DIGEST_DOMAIN,
    PREVOUTS_DIGEST_DOMAIN, SIGHASH_PREIMAGE_LEN, TXID_DOMAIN, TX_MERKLE_ROOT_DOMAIN,
    WITNESS_COMMITMENT_ROOT_DOMAIN, WITNESS_HASH_DOMAIN, WTXID_DOMAIN,
};

const VECTORS_JSON: &str = include_str!("../../../vectors/codec_vectors.json");

// Minimal JSON reader for the vector file (objects, arrays, strings,
// numbers). Keeps this test dependency-free, following the pattern of
// `domain_merkle_vectors.rs`.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Str(String),
    Num(u64),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

struct Parser<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while matches!(self.chars.peek(), Some(c) if c.is_whitespace()) {
            self.chars.next();
        }
    }

    fn expect(&mut self, want: char) {
        self.ws();
        assert_eq!(
            self.chars.next(),
            Some(want),
            "expected {want:?} in vectors JSON"
        );
    }

    fn string(&mut self) -> String {
        self.expect('"');
        let mut out = String::new();
        loop {
            match self.chars.next() {
                Some('"') => return out,
                Some('\\') => match self.chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(c) => out.push(c),
                    None => panic!("unterminated escape in vectors JSON"),
                },
                Some(c) => out.push(c),
                None => panic!("unterminated string in vectors JSON"),
            }
        }
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.chars.peek() {
            Some('{') => {
                self.chars.next();
                let mut fields = Vec::new();
                loop {
                    self.ws();
                    if self.chars.peek() == Some(&'}') {
                        self.chars.next();
                        return Json::Obj(fields);
                    }
                    if !fields.is_empty() {
                        self.expect(',');
                    }
                    let key = self.string();
                    self.expect(':');
                    let val = self.value();
                    fields.push((key, val));
                }
            }
            Some('[') => {
                self.chars.next();
                let mut items = Vec::new();
                loop {
                    self.ws();
                    if self.chars.peek() == Some(&']') {
                        self.chars.next();
                        return Json::Arr(items);
                    }
                    if !items.is_empty() {
                        self.expect(',');
                    }
                    items.push(self.value());
                }
            }
            Some('"') => Json::Str(self.string()),
            Some(c) if c.is_ascii_digit() => {
                let mut n: u64 = 0;
                while let Some(c) = self.chars.peek() {
                    if let Some(d) = c.to_digit(10) {
                        n = n * 10 + d as u64;
                        self.chars.next();
                    } else {
                        break;
                    }
                }
                Json::Num(n)
            }
            other => panic!("unexpected JSON token: {other:?}"),
        }
    }
}

fn get<'a>(obj: &'a Json, key: &str) -> &'a Json {
    match obj {
        Json::Obj(fields) => fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .unwrap_or_else(|| panic!("missing key {key}")),
        _ => panic!("expected object"),
    }
}

fn get_opt<'a>(obj: &'a Json, key: &str) -> Option<&'a Json> {
    match obj {
        Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn as_str(j: &Json) -> &str {
    match j {
        Json::Str(s) => s,
        _ => panic!("expected string"),
    }
}

fn as_num(j: &Json) -> u64 {
    match j {
        Json::Num(n) => *n,
        _ => panic!("expected number"),
    }
}

fn as_arr(j: &Json) -> &[Json] {
    match j {
        Json::Arr(items) => items,
        _ => panic!("expected array"),
    }
}

fn from_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length");
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("hex digit");
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex digit");
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn expected_error(name: &str) -> CodecError {
    match name {
        "truncated" => CodecError::Truncated,
        "trailing_bytes" => CodecError::TrailingBytes,
        "non_minimal_compact_size" => CodecError::NonMinimalCompactSize,
        "mersenne31_out_of_range" => CodecError::Mersenne31OutOfRange,
        "non_canonical_n_bits" => CodecError::NonCanonicalNBits,
        "unknown_scheme_id" => CodecError::UnknownSchemeId,
        "invalid_header_version" => CodecError::InvalidHeaderVersion,
        "timestamp_out_of_range" => CodecError::TimestampOutOfRange,
        "amount_out_of_range" => CodecError::AmountOutOfRange,
        "vec_too_long" => CodecError::VecTooLong,
        "empty_vector" => CodecError::EmptyVector,
        "invalid_tag" => CodecError::InvalidTag,
        "coinbase_height0_outputs" => CodecError::CoinbaseHeight0Outputs,
        "coinbase_burn_output" => CodecError::CoinbaseBurnOutput,
        "invalid_tx_version" => CodecError::InvalidTxVersion,
        "witness_length_mismatch" => CodecError::WitnessLengthMismatch,
        "invalid_domain_byte" => CodecError::InvalidDomainByte,
        "invalid_spend_branch_tag" => CodecError::InvalidSpendBranchTag,
        other => panic!("unknown error class {other}"),
    }
}

/// Check a fixed-length domain preimage shell: domain byte first
/// (wrong domain rejects before length checks, matching the Lean
/// `domainByteCodec` order), then exact length.
fn check_domain_shell(bytes: &[u8], domain: u8, len: usize) -> Result<(), CodecError> {
    if bytes.is_empty() {
        return Err(CodecError::Truncated);
    }
    if bytes[0] != domain {
        return Err(CodecError::InvalidDomainByte);
    }
    if bytes.len() < len {
        return Err(CodecError::Truncated);
    }
    if bytes.len() > len {
        return Err(CodecError::TrailingBytes);
    }
    Ok(())
}

/// Decode `bytes` as `kind` whole-object and re-encode; on success
/// returns the re-encoded bytes (which must equal the input).
fn decode_reencode(kind: &str, bytes: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut cur = Cursor::new(bytes);
    let out = match kind {
        "u8" => vec![cur.read_u8()?],
        "u32le" => cur.read_u32le()?.to_le_bytes().to_vec(),
        "u64le" => cur.read_u64le()?.to_le_bytes().to_vec(),
        "compact_size" => {
            let v = cur.read_compact_size()?;
            let mut o = Vec::new();
            write_compact_size(v, &mut o);
            o
        }
        "mersenne31" => cur.read_mersenne31()?.to_le_bytes().to_vec(),
        "n_bits" => cur.read_n_bits()?.to_le_bytes().to_vec(),
        "scheme_id" => vec![cur.read_scheme_id()?.to_byte()],
        "header" => BlockHeader::decode(&mut cur)?.encode().to_vec(),
        "tx_out" => TxOut::decode(&mut cur)?.encode(),
        "tx_in" => TxIn::decode(&mut cur)?.encode().to_vec(),
        "base_tx" => BaseTx::decode(&mut cur)?.encode(),
        "input_witness" => InputWitness::decode(&mut cur)?.encode(),
        "tx_witness" => TxWitness::decode(&mut cur)?.encode(),
        "transaction" => Transaction::decode(&mut cur)?.encode(),
        "block" => Block::decode(&mut cur)?.encode(),
        "txid_preimage" => {
            check_domain_shell(bytes, TXID_DOMAIN, usize::MAX.min(bytes.len()))?;
            let base = BaseTx::decode_exact(&bytes[1..])?;
            return Ok(txid_preimage(&base));
        }
        "witness_hash_preimage" => {
            check_domain_shell(bytes, WITNESS_HASH_DOMAIN, usize::MAX.min(bytes.len()))?;
            let wit = TxWitness::decode_exact(&bytes[1..])?;
            return Ok(witness_hash_preimage(&wit));
        }
        "wtxid_preimage" => {
            check_domain_shell(bytes, WTXID_DOMAIN, 65)?;
            let mut txid = [0u8; 32];
            txid.copy_from_slice(&bytes[1..33]);
            let mut whash = [0u8; 32];
            whash.copy_from_slice(&bytes[33..65]);
            return Ok(wtxid_preimage(&txid, &whash).to_vec());
        }
        "block_id_preimage" => {
            check_domain_shell(bytes, BLOCK_ID_DOMAIN, 145)?;
            let header = BlockHeader::decode_exact(&bytes[1..])?;
            return Ok(block_id_preimage(&header).to_vec());
        }
        "tx_merkle_root_preimage" => {
            check_domain_shell(bytes, TX_MERKLE_ROOT_DOMAIN, 41)?;
            let mut count = [0u8; 8];
            count.copy_from_slice(&bytes[1..9]);
            let mut root = [0u8; 32];
            root.copy_from_slice(&bytes[9..41]);
            return Ok(tx_merkle_root_preimage(u64::from_le_bytes(count), &root).to_vec());
        }
        "witness_commitment_root_preimage" => {
            check_domain_shell(bytes, WITNESS_COMMITMENT_ROOT_DOMAIN, 41)?;
            let mut count = [0u8; 8];
            count.copy_from_slice(&bytes[1..9]);
            let mut root = [0u8; 32];
            root.copy_from_slice(&bytes[9..41]);
            return Ok(witness_commitment_root_preimage(u64::from_le_bytes(count), &root).to_vec());
        }
        "locking_digest_preimage" => {
            if bytes.is_empty() {
                return Err(CodecError::Truncated);
            }
            if bytes[0] != LOCKING_DIGEST_DOMAIN {
                return Err(CodecError::InvalidDomainByte);
            }
            if bytes.len() < 2 {
                return Err(CodecError::Truncated);
            }
            if bytes[1] == 0x00 {
                // SingleSig: validate scheme and exact 35-byte shape.
                check_domain_shell(bytes, LOCKING_DIGEST_DOMAIN, 35)?;
                let scheme = SchemeId::from_byte(bytes[2])?;
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&bytes[3..35]);
                return Ok(single_sig_locking_preimage(scheme, &pk).to_vec());
            }
            return Ok(locking_digest_preimage(bytes[1], &bytes[2..]));
        }
        "prevouts_digest_preimage" => {
            check_domain_shell(bytes, PREVOUTS_DIGEST_DOMAIN, bytes.len().max(5))?;
            if bytes.len() < 5 {
                return Err(CodecError::Truncated);
            }
            let count = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
            if bytes.len() < 5 + 36 * count {
                return Err(CodecError::Truncated);
            }
            if bytes.len() > 5 + 36 * count {
                return Err(CodecError::TrailingBytes);
            }
            let mut inputs = Vec::new();
            for i in 0..count {
                let off = 5 + 36 * i;
                let mut prev_txid = [0u8; 32];
                prev_txid.copy_from_slice(&bytes[off..off + 32]);
                let prev_vout = u32::from_le_bytes([
                    bytes[off + 32],
                    bytes[off + 33],
                    bytes[off + 34],
                    bytes[off + 35],
                ]);
                inputs.push(TxIn {
                    prev_txid,
                    prev_vout,
                    min_input_age_blocks: 0,
                });
            }
            return Ok(prevouts_digest_preimage(&inputs));
        }
        "amounts_digest_preimage" => {
            if bytes.is_empty() {
                return Err(CodecError::Truncated);
            }
            if bytes[0] != 0x22 {
                return Err(CodecError::InvalidDomainByte);
            }
            if bytes.len() < 5 {
                return Err(CodecError::Truncated);
            }
            let count = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
            if bytes.len() < 5 + 8 * count {
                return Err(CodecError::Truncated);
            }
            if bytes.len() > 5 + 8 * count {
                return Err(CodecError::TrailingBytes);
            }
            let mut amounts = Vec::new();
            for i in 0..count {
                let off = 5 + 8 * i;
                let mut b = [0u8; 8];
                b.copy_from_slice(&bytes[off..off + 8]);
                amounts.push(u64::from_le_bytes(b));
            }
            return Ok(amounts_digest_preimage(&amounts));
        }
        "locking_digests_preimage" => {
            if bytes.is_empty() {
                return Err(CodecError::Truncated);
            }
            if bytes[0] != 0x23 {
                return Err(CodecError::InvalidDomainByte);
            }
            if bytes.len() < 5 {
                return Err(CodecError::Truncated);
            }
            let count = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
            if bytes.len() < 5 + 32 * count {
                return Err(CodecError::Truncated);
            }
            if bytes.len() > 5 + 32 * count {
                return Err(CodecError::TrailingBytes);
            }
            let mut digests = Vec::new();
            for i in 0..count {
                let off = 5 + 32 * i;
                let mut d = [0u8; 32];
                d.copy_from_slice(&bytes[off..off + 32]);
                digests.push(d);
            }
            return Ok(locking_digests_preimage(&digests));
        }
        "input_ages_digest_preimage" => {
            if bytes.is_empty() {
                return Err(CodecError::Truncated);
            }
            if bytes[0] != 0x24 {
                return Err(CodecError::InvalidDomainByte);
            }
            if bytes.len() < 5 {
                return Err(CodecError::Truncated);
            }
            let count = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
            if bytes.len() < 5 + 4 * count {
                return Err(CodecError::Truncated);
            }
            if bytes.len() > 5 + 4 * count {
                return Err(CodecError::TrailingBytes);
            }
            let mut inputs = Vec::new();
            for i in 0..count {
                let off = 5 + 4 * i;
                let age = u32::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                ]);
                inputs.push(TxIn {
                    prev_txid: [0u8; 32],
                    prev_vout: 0,
                    min_input_age_blocks: age,
                });
            }
            return Ok(input_ages_digest_preimage(&inputs));
        }
        "outputs_digest_preimage" => {
            if bytes.is_empty() {
                return Err(CodecError::Truncated);
            }
            if bytes[0] != 0x25 {
                return Err(CodecError::InvalidDomainByte);
            }
            if bytes.len() < 5 {
                return Err(CodecError::Truncated);
            }
            let count = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
            let mut c = Cursor::new(&bytes[5..]);
            let mut outputs = Vec::new();
            for _ in 0..count {
                outputs.push(TxOut::decode(&mut c)?);
            }
            c.finish()?;
            return Ok(outputs_digest_preimage(&outputs));
        }
        "sighash_preimage" => {
            let s = SighashPreimage::decode_exact(bytes)?;
            return Ok(s.encode().to_vec());
        }
        other => panic!("unknown vector kind {other}"),
    };
    cur.finish()?;
    Ok(out)
}

/// The numeric value of a decoded primitive vector, for the `value`
/// cross-check.
fn decode_value(kind: &str, bytes: &[u8]) -> Option<u64> {
    let mut cur = Cursor::new(bytes);
    let v = match kind {
        "u8" => cur.read_u8().ok()? as u64,
        "u32le" => cur.read_u32le().ok()? as u64,
        "u64le" => cur.read_u64le().ok()?,
        "compact_size" => cur.read_compact_size().ok()?,
        "mersenne31" => cur.read_mersenne31().ok()? as u64,
        "n_bits" => cur.read_n_bits().ok()? as u64,
        "scheme_id" => cur.read_scheme_id().ok()?.to_byte() as u64,
        _ => return None,
    };
    Some(v)
}

// Test-only SHA3-256 (Keccak-f[1600], rate 136, suffix 0x06), so the
// differential test can recompute every `digest` field without adding
// a crate dependency. Validated below against the empty-string
// digest and the spec vectors themselves.
fn keccak_f1600(state: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    // Rotation offsets r[x][y], lane index x + 5*y.
    const R: [[u32; 5]; 5] = [
        [0, 36, 3, 41, 18],
        [1, 44, 10, 45, 2],
        [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56],
        [27, 20, 39, 8, 14],
    ];
    for round in 0..24 {
        // Theta.
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for x in 0..5 {
            for y in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }
        // Rho + Pi.
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = state[x + 5 * y].rotate_left(R[x][y]);
            }
        }
        // Chi.
        for x in 0..5 {
            for y in 0..5 {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // Iota.
        state[0] ^= RC[round];
    }
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut chunks = data.chunks_exact(RATE);
    for block in &mut chunks {
        for (i, lane_bytes) in block.chunks_exact(8).enumerate() {
            let mut b = [0u8; 8];
            b.copy_from_slice(lane_bytes);
            state[i] ^= u64::from_le_bytes(b);
        }
        keccak_f1600(&mut state);
    }
    let rem = chunks.remainder();
    let mut block = [0u8; RATE];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x06;
    block[RATE - 1] ^= 0x80;
    for (i, lane_bytes) in block.chunks_exact(8).enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(lane_bytes);
        state[i] ^= u64::from_le_bytes(b);
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

#[test]
fn sha3_256_test_implementation_is_correct() {
    assert_eq!(
        to_hex(&sha3_256(b"")),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        to_hex(&sha3_256(b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
}

#[test]
fn valid_vectors_decode_and_reencode_byte_for_byte() {
    let root = Parser {
        chars: VECTORS_JSON.chars().peekable(),
    }
    .value();
    let valid = as_arr(get(&root, "valid"));
    assert_eq!(valid.len(), 79, "expected 79 valid codec vectors");
    let mut digests_checked = 0usize;
    for v in valid {
        let name = as_str(get(v, "name"));
        let kind = as_str(get(v, "kind"));
        let bytes = from_hex(as_str(get(v, "hex")));
        let re = decode_reencode(kind, &bytes)
            .unwrap_or_else(|e| panic!("valid vector {name} rejected: {e:?}"));
        assert_eq!(
            re, bytes,
            "valid vector {name} did not re-encode byte-for-byte"
        );
        if let Some(val) = get_opt(v, "value") {
            assert_eq!(
                decode_value(kind, &bytes),
                Some(as_num(val)),
                "valid vector {name} value mismatch"
            );
        }
        if let Some(digest) = get_opt(v, "digest") {
            assert_eq!(
                to_hex(&sha3_256(&bytes)),
                as_str(digest),
                "valid vector {name} digest mismatch"
            );
            digests_checked += 1;
        }
    }
    assert_eq!(digests_checked, 21, "expected 21 digest-bearing vectors");
}

#[test]
fn invalid_vectors_are_rejected_with_named_error() {
    let root = Parser {
        chars: VECTORS_JSON.chars().peekable(),
    }
    .value();
    let invalid = as_arr(get(&root, "invalid"));
    assert_eq!(invalid.len(), 83, "expected 83 invalid codec vectors");
    for v in invalid {
        let name = as_str(get(v, "name"));
        let kind = as_str(get(v, "kind"));
        let bytes = from_hex(as_str(get(v, "hex")));
        let want = expected_error(as_str(get(v, "error")));
        match decode_reencode(kind, &bytes) {
            Ok(_) => panic!("invalid vector {name} was accepted"),
            Err(got) => assert_eq!(
                got, want,
                "invalid vector {name} rejected with wrong error class"
            ),
        }
    }
}

#[test]
fn fixed_length_vectors_have_exact_lengths() {
    let root = Parser {
        chars: VECTORS_JSON.chars().peekable(),
    }
    .value();
    let mut sighash_checked = 0usize;
    for v in as_arr(get(&root, "valid")) {
        let kind = as_str(get(v, "kind"));
        let bytes = from_hex(as_str(get(v, "hex")));
        match kind {
            "header" => {
                assert_eq!(bytes.len(), 144, "header vector must be 144 bytes");
                let h = BlockHeader::decode_exact(&bytes).expect("header decodes");
                assert_eq!(h.encode().to_vec(), bytes);
            }
            "sighash_preimage" => {
                assert_eq!(bytes.len(), 227, "sighash vector must be 227 bytes");
                assert_eq!(bytes.len(), SIGHASH_PREIMAGE_LEN);
                assert_eq!(bytes[0], 0x20, "sighash domain byte must be 0x20");
                assert_eq!(bytes[226], 0x00, "spend branch tag must be 0x00");
                let s = SighashPreimage::decode_exact(&bytes).expect("sighash decodes");
                assert_eq!(s.encode().to_vec(), bytes);
                sighash_checked += 1;
            }
            "input_witness" => {
                assert_eq!(bytes.len(), INPUT_WITNESS_LEN);
                assert_eq!(bytes[0], 0x00, "template tag must be 0x00");
            }
            "tx_in" => assert_eq!(bytes.len(), 40),
            "wtxid_preimage" => {
                assert_eq!(bytes.len(), 65, "wtxid preimage must be 65 bytes");
                assert_eq!(bytes[0], 0x12, "wtxid domain byte must be 0x12");
            }
            "block_id_preimage" => {
                assert_eq!(bytes.len(), 145, "block_id preimage must be 145 bytes");
                assert_eq!(bytes[0], 0x06, "block_id domain byte must be 0x06");
            }
            "txid_preimage" => assert_eq!(bytes[0], 0x10, "txid domain byte must be 0x10"),
            "witness_hash_preimage" => {
                assert_eq!(bytes[0], 0x11, "witness_hash domain byte must be 0x11")
            }
            _ => {}
        }
    }
    assert_eq!(sighash_checked, 2, "expected 2 sighash vectors");
}

#[test]
fn genesis_and_s1_vectors_match_spec_anchors() {
    let root = Parser {
        chars: VECTORS_JSON.chars().peekable(),
    }
    .value();
    let find = |name: &str| -> Vec<u8> {
        for v in as_arr(get(&root, "valid")) {
            if as_str(get(v, "name")) == name {
                return from_hex(as_str(get(v, "hex")));
            }
        }
        panic!("missing vector {name}");
    };
    // G-0: 11-zero-byte coinbase, 12-byte transaction, spec digests.
    assert_eq!(find("base-tx-g0-coinbase"), vec![0u8; 11]);
    assert_eq!(find("tx-g0"), vec![0u8; 12]);
    assert_eq!(find("tx-witness-empty"), vec![0x00]);
    let g0 = Transaction::decode_exact(&find("tx-g0")).expect("G-0 tx decodes");
    assert_eq!(g0.base().coinbase_height(), Some(0));
    assert_eq!(
        to_hex(&sha3_256(&txid_preimage(&g0.base()))),
        "04c201f85150b3b9c157fb4cc47738bee9c8703cbe1446bb4640344ab0c84d9c"
    );
    assert_eq!(
        to_hex(&sha3_256(&witness_hash_preimage(&g0.witness()))),
        "fc7db002e53e3950727d62e261d9b6ad0eb6c39071b82f43c94b699f29b91b81"
    );
    // Coinbase refine cases: h1-empty accepts; h0-with-outputs is an
    // invalid vector (covered above), here the height separation.
    let h1 = BaseTx::decode_exact(&find("base-tx-coinbase-h1-empty")).expect("h1 coinbase decodes");
    assert_eq!(h1.coinbase_height(), Some(1));
    assert_ne!(txid_preimage(&g0.base()), txid_preimage(&h1));
    // S-1: sub-digest digests and the 227-byte sighash message.
    assert_eq!(
        to_hex(&sha3_256(&find("prevouts-digest-preimage-s1"))),
        "bf696494ea2da8b66705380c73e684aecb2ba744a2868e7addc614f16367d53c"
    );
    assert_eq!(
        to_hex(&sha3_256(&find("outputs-digest-preimage-s1"))),
        "aad76dd42281c5f9352a12b0e4d0bc0d1db93caea70dd527d468078a00b62ce8"
    );
    assert_eq!(
        to_hex(&sha3_256(&find("sighash-s1"))),
        "381e9c52663f7459979e2ebf52f0690cdc267375a5b364bd2e8a61e67015e02f"
    );
    // Block framing: the G-0 block's first tx is the genesis coinbase.
    let block = Block::decode_exact(&find("block-g0")).expect("G-0 block decodes");
    assert_eq!(block.txs().len(), 1);
    assert!(block.contextual_valid(0));
    assert!(!block.contextual_valid(1));
    assert_eq!(
        to_hex(&sha3_256(&block_id_preimage(&block.header()))),
        "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3"
    );
}

#[test]
fn scheme_ids_in_vectors_are_closed_genesis_set() {
    assert_eq!(SchemeId::from_byte(1).unwrap().to_byte(), 1);
    assert_eq!(SchemeId::from_byte(2).unwrap().to_byte(), 2);
}

#[test]
fn root_helpers_reproduce_g0_g2_header_roots() {
    let root = Parser {
        chars: VECTORS_JSON.chars().peekable(),
    }
    .value();
    let find = |name: &str| -> Vec<u8> {
        for v in as_arr(get(&root, "valid")) {
            if as_str(get(v, "name")) == name {
                return from_hex(as_str(get(v, "hex")));
            }
        }
        panic!("missing vector {name}");
    };
    // For G-0 and G-2: derive txid/wtxid from the coinbase and the
    // empty witness through the actual helpers (not fixture
    // literals), then both root helpers must reproduce the roots
    // committed in the decoded header.
    for (coinbase, header) in [
        ("base-tx-g0-coinbase", "header-g0"),
        ("base-tx-g2-coinbase", "header-g2"),
    ] {
        let base = BaseTx::decode_exact(&find(coinbase)).expect("coinbase decodes");
        let witness =
            TxWitness::decode_exact(&find("tx-witness-empty")).expect("empty witness decodes");
        let tx = Transaction::new(base, witness).expect("consistent tx");
        let txid = txid(&sha3_256, &tx.base());
        let wtxid = wtxid(&sha3_256, &tx);
        // witness_hash composition is exercised inside wtxid; check
        // it directly too.
        assert_eq!(
            witness_hash(&sha3_256, &tx.witness()),
            sha3_256(&witness_hash_preimage(&tx.witness()))
        );
        let header = BlockHeader::decode_exact(&find(header)).expect("header decodes");
        assert_eq!(
            tx_merkle_root(&sha3_256, &[txid]),
            Some(header.tx_merkle_root()),
            "{coinbase}: tx_merkle_root helper must match header"
        );
        assert_eq!(
            witness_commitment_root(&sha3_256, &[wtxid]),
            Some(header.witness_commitment_root()),
            "{coinbase}: witness_commitment_root helper must match header"
        );
    }
}

#[test]
fn spend_digests_shared_once_s1_message_and_mismatch() {
    // S-1 (§4.4.1): two inputs, amounts 5000/7000, locking digests
    // [0xaa;32]/[0xbb;32], outputs Spendable 9000/[0xcc;32] +
    // BurnData 1000/"pqr". Genesis id is block_id(G-0).
    let inputs = vec![
        TxIn {
            prev_txid: [0x11; 32],
            prev_vout: 0,
            min_input_age_blocks: 0,
        },
        TxIn {
            prev_txid: [0x22; 32],
            prev_vout: 3,
            min_input_age_blocks: 720,
        },
    ];
    let outputs = vec![
        TxOut::spendable(9_000, [0xCC; 32]).expect("spendable output"),
        TxOut::burn_data(1_000, b"pqr".to_vec()).expect("burn output"),
    ];
    let calls = std::cell::Cell::new(0usize);
    let counting = |b: &[u8]| {
        calls.set(calls.get() + 1);
        sha3_256(b)
    };
    let digests = SpendDigests::prepare(
        &counting,
        &inputs,
        &[5_000, 7_000],
        &[[0xAA; 32], [0xBB; 32]],
        &outputs,
    )
    .expect("S-1 metadata lengths match");
    assert_eq!(
        to_hex(&digests.prevouts_digest),
        "bf696494ea2da8b66705380c73e684aecb2ba744a2868e7addc614f16367d53c"
    );
    assert_eq!(
        to_hex(&digests.amounts_digest),
        "1732e98c027c1ab3bbc4065a319cd7c309c33916aa9f48eefae1d1503c9f2b9c"
    );
    assert_eq!(
        to_hex(&digests.locking_digests_digest),
        "8faa6342bb8b5962bcac62bf1b8d89df95a7fa14be5037551355ed4e6c6ebc6a"
    );
    assert_eq!(
        to_hex(&digests.input_ages_digest),
        "0701f2173be5948b201798c3f2c0cb3ed7ea2f0a5027b92607f561d6c191eec8"
    );
    assert_eq!(
        to_hex(&digests.outputs_digest),
        "aad76dd42281c5f9352a12b0e4d0bc0d1db93caea70dd527d468078a00b62ce8"
    );
    let genesis_id: [u8; 32] =
        from_hex("1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3")
            .try_into()
            .expect("32-byte genesis id");
    let s0 = digests.sighash_preimage(genesis_id, 0, 12_000, 2_000, 0, SchemeId::SlhDsaSha2);
    let s1 = digests.sighash_preimage(genesis_id, 0, 12_000, 2_000, 1, SchemeId::SlhDsaSha2);
    // Five shared sub-digest hash calls total for both indices.
    assert_eq!(calls.get(), 5);
    // Index 1 message matches the published §4.4.1 S-1 message.
    assert_eq!(
        to_hex(&sha3_256(&s1.encode())),
        "381e9c52663f7459979e2ebf52f0690cdc267375a5b364bd2e8a61e67015e02f"
    );
    assert_eq!(s0.prevouts_digest(), s1.prevouts_digest());
    assert_ne!(s0.encode(), s1.encode());
    // Mismatched metadata lengths are rejected before hashing.
    assert_eq!(
        SpendDigests::prepare(
            &counting,
            &inputs,
            &[5_000],
            &[[0xAA; 32], [0xBB; 32]],
            &outputs,
        ),
        Err(CodecError::PrevoutMetadataLengthMismatch)
    );
    assert_eq!(
        SpendDigests::prepare(&counting, &inputs, &[5_000, 7_000], &[[0xAA; 32]], &outputs,),
        Err(CodecError::PrevoutMetadataLengthMismatch)
    );
    assert_eq!(calls.get(), 5);
}
