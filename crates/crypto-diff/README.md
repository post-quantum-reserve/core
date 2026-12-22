# crypto-diff

Differential cryptographic testing harness implementing the standardized-primitive
admission gate in `ARCHITECTURE.md` section 8(b) (#79 hashes, #85 SLH-DSA).

It cross-checks independent implementations of the admitted hash primitives so a
silent divergence in any one of them fails CI instead of reaching the wire:

| Primitive | Oracle | Compared against |
|---|---|---|
| SHA3-256 | `libcrux-sha3` (formally verified) | RustCrypto `sha3` |
| SHAKE256 (32-byte output) | `libcrux-sha3` | RustCrypto `shake` |
| SHA-256 | `libcrux-sha2` | RustCrypto `sha2`, clean-room `pq_bench::sha256` |
| BLAKE3 (`hash` mode, 32-byte output) | designers' `blake3` | `blake3_clean`, written in this crate from the paper |
| SLH-DSA-SHA2-128s (`scheme_id = 0x01`) | RustCrypto `slh-dsa` | `integritychain/fips205` |
| SLH-DSA-SHAKE-128s (`scheme_id = 0x02`) | RustCrypto `slh-dsa` | `integritychain/fips205` |

## Pinned versions

Exact versions are pinned with `=` requirements in `Cargo.toml` and locked in the
workspace `Cargo.lock`:

- `libcrux-sha3 =0.0.13`
- `libcrux-sha2 =0.0.11`
- `sha3 =0.12.0`
- `sha2 =0.11.3`
- `shake =0.1.0` (RustCrypto split SHAKE out of the `sha3` crate in the 0.12
  series; SHAKE256 is required because `SLH-DSA-SHAKE-128s` depends on it)
- `blake3 =1.8.9` (`CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception`),
  `default-features = false` with only `pure`, so no C or assembly is built
- `ruint =1.21.1` (`MIT`), dev-dependency only: the 256-bit oracle for the
  `core-types` integer kernel of #86 section 3
- `pq-bench` (workspace path dependency, for the clean-room SHA-256)
- `slh-dsa =0.2.0` (RustCrypto, `Apache-2.0 OR MIT`)
- `fips205 =0.5.0` (`integritychain/fips205`, `MIT OR Apache-2.0`),
  `default-features = false` with only the `slh-dsa-sha2-128s` and
  `slh-dsa-shake-128s` parameter-set features, so no OS RNG
  (`default-rng`/`getrandom`) enters the tree; hedged signing in the
  tests uses a fixed-seed deterministic RNG

All are `MIT`/`Apache-2.0` and pass Gate G0 (`cargo deny check licenses`) with no
`deny.toml` waivers.

## Feature-flag / reproducibility policy

- Default features only. The libcrux SIMD features (`simd128`, `simd256`) and
  `libcrux-sha2/expose-hacl` stay **disabled**, so the harness exercises the
  portable code paths and builds identically on any CI runner without
  target-specific flags. No C/ASM build steps are involved: both libcrux crates
  compile as pure Rust (`libcrux-hacl-rs` is the Rust port of HACL*).
- No lattice crates (`libcrux-ml-dsa`, `libcrux-ml-kem`) are imported; Layer 1
  stays strictly hash-based per `CONSTITUTION.md` section 2.1.
- `crates/core-types` and `crates/pq-bench` gain zero new dependencies; every
  external dependency lives in this crate only.

## What the tests cover

`tests/differential.rs` (run by Gate G3 in debug and release):

- Official NIST known-answer vectors (verbatim CAVP/ACVP cases, see
  "Fixture provenance" below), checked against every implementation.
- Repo-specific fixtures, labelled as such and never counted as official
  coverage: all-`a` inputs at the 136-byte Keccak rate boundary, the
  144-byte baseline header and the 176-byte MMR-header candidate (#72),
  plus SHA3-256 / SHAKE256 digests of the FIPS 180-4 example inputs
  (`abc`, the 56-byte message, 1,000,000 x `a`; only the SHA-256 column
  of those rows is a published FIPS 180-4 example value).
- A deterministic differential corpus (fixed-seed xorshift64*, byte-identical on
  every run) over **every** input length `0..=4096` for SHA3-256, SHAKE256 and
  the three-way SHA-256 comparison.
- Streaming parity: chunked/incremental updates (chunk sizes 1, 3, 63, 64, 65,
  135, 136, 137, 1024) with empty updates interleaved, against one-shot digests.
- `reset()` / repeated `finalize()` cycles per implementation, including
  libcrux-sha2's non-consuming `finish`.
- Unaligned sub-slices at offsets 1..16 across boundary lengths.

`tests/blake3_differential.rs` compares the pinned `blake3` crate with
`src/blake3_clean.rs`, which was written from the BLAKE3 paper without consulting
the designers' code (its module doc gives the sources and the limits of that
claim). It covers every input length `0..=4096`, both sides of each chunk boundary
up to 16 chunks and 64 and 144 bytes past it, a 100-chunk input, the 144-byte and
176-byte header lengths, streaming with empty updates, and single-bit flips. The
upper half of the 64-bit chunk counter needs an input of over 4 TiB, so a unit test in `src/blake3_clean.rs`
compares single chunks at high offsets with the crate's `hazmat` API instead.

`tests/u256_oracle.rs` (run by Gate G3 in debug and release) compares every
operation of the `core-types` 256-bit kernel, `block_work` and the 384-bit
chainwork accumulator (#86 section 3) with `ruint`: all 6,561 pairs of values
whose limbs are 0, 1 or `u64::MAX`, then 100,000 fixed-seed pairs weighted
towards those limbs.

## Fixture provenance

Official rows in `tests/differential.rs`
(`official_nist_vectors_all_implementations`) are copied verbatim -
message hex and expected digest - from these pinned upstream sources.
Each row carries its case ID in the test table.

CAVP byte-oriented response files, from
<https://csrc.nist.gov/Projects/cryptographic-algorithm-validation-program/Secure-Hashing>:

- `shabytetestvectors.zip`,
  SHA-256 of archive `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`.
  Cases used: `shabytetestvectors/SHA256ShortMsg.rsp` `Len = 0, 24, 448`
  and `shabytetestvectors/SHA256LongMsg.rsp` `Len = 1304` (`Len` is the
  message length in bits; `Len = 0` is the empty message, written
  `Msg = 00` in the `.rsp` file).
- `sha-3bytetestvectors.zip`,
  SHA-256 of archive `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`.
  Cases used: `SHA3_256ShortMsg.rsp` `Len = 0, 24, 448, 1088`
  (1088 bits = the 136-byte Keccak rate boundary).
- `shakebytetestvectors.zip`,
  SHA-256 of archive `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7`.
  Cases used, all from the `[Outputlen = 256]` section to match this
  harness's 32-byte SHAKE256 output: `SHAKE256ShortMsg.rsp`
  `Len = 0, 24, 448, 1088` (1088 bits = the 136-byte Keccak rate
  boundary) and `SHAKE256LongMsg.rsp` `Len = 2184`. These CAVP rows
  replaced the ACVP `SHAKE-256-1.0` sample rows (`isSample = true`
  upstream) used in an earlier revision of this PR, so SHAKE256
  official coverage no longer depends on a sample vector set.

ACVP demo vector sets, `usnistgov/ACVP-Server` pinned at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`, files
`gen-val/json-files/<algorithm>/prompt.json` (messages) and
`expectedResults.json` (digests), all `tgId = 1` (AFT):

- `SHA2-256-1.0`: `tcId = 62` (len 1720), `tcId = 131` (len 2048),
  `tcId = 339` (len 4096).
- `SHA3-256-2.0`: `tcId = 843` (len 24), `tcId = 1191` (len 1088).
SHAKE256 rows come from the CAVP `shakebytetestvectors.zip` archive
above, not ACVP: where NIST publishes a legacy CAVP `.rsp` archive
(SHA-2/SHA-3/SHAKE) this harness prefers it over an ACVP sample set
(`isSample = true`). For post-2024 FIPS 205 NIST publishes no legacy
CAVP archive, so the ACVP-Server sample sets below are the canonical
public NIST KAT distribution for SLH-DSA and are used, labelled as
sample/demo vectors, for that suite.

BLAKE3 rows in `tests/fixtures/blake3_official.rs` are the unkeyed `hash`
outputs, cut to 32 bytes, of all 35 cases in `test_vectors/test_vectors.json`
from `BLAKE3-team/BLAKE3` tag `1.8.9` (commit
`3d2992d47ca48a023da9f20dd458d1dadc3ab895`), SHA-256 of the file
`dcb91ea8accc77e6d6e632af7cdc1a99a9f3ae78cf648da595c7d064db32f624`.
`tests/blake3_official.rs` checks the pinned `blake3` crate against them, and
`tests/blake3_differential.rs` checks `src/blake3_clean.rs` against them.

Everything else in the KAT table is a repo-specific fixture: the
all-`a` 136 / 144 / 176-byte header-length rows and the SHA3-256 /
SHAKE256 digests of the FIPS 180-4 example inputs were computed and
cross-checked across all implementations in this crate plus an
independent implementation, then pinned. They pin header-length
behaviour; they are not NIST cases and must not be cited as official
section 8(b) coverage.

## SLH-DSA suite (#85)

`tests/slh_dsa.rs` covers both genesis schemes in both implementations:

- Trimmed NIST ACVP FIPS 205 demo vectors (`keyGen`, `sigGen`, `sigVer`;
  pure and `HashSLH-DSA`, empty and 255-byte contexts, valid and invalid
  signatures) from `tests/fixtures/slh_dsa_acvp.rs`. The fixture is
  generated by `scripts/extract_acvp_slh_dsa.py` from
  `usnistgov/ACVP-Server` at commit
  `c719d09ba78c58c8a2083f0967c23fafb2e088bc`; the script verifies the
  SHA-256 of all six upstream files against pinned constants before
  extracting, and `tests/fixtures/slh_dsa_acvp.manifest.json` records
  the upstream hashes, the selection rules, the case counts
  (4 keyGen / 8 sigGen / 12 sigVer) and the fixture SHA-256, which a
  test asserts against the committed fixture. Every sigGen case is
  signed by both implementations against the expected bytes. The
  committed fixture is about 0.48 MiB instead of the roughly 67 MiB of
  raw upstream JSON, and CI runs fully offline. The upstream sets are
  ACVP sample sets (`isSample = true`): they are demo vectors, not a
  CAVP validation, and are labelled as such.
- Cross-signing in both directions across multiple deterministic
  keygen seeds, deterministic and hedged. Deterministic signatures
  must be byte-identical across the two implementations, not merely
  cross-verifiable, and hedged signatures fed the same opt_rand to
  both signers must match byte-for-byte too. The workspace dev
  profile raises opt-level only for this harness and its crypto
  dependencies; debug-assertions and overflow-checks remain enabled.
- `HashSLH-DSA`: fips205 exposes it natively; `slh-dsa` has no
  HashSLH-DSA API, so that side signs the FIPS 205 section 10.2.2
  message representative `M' = 0x01 || len(ctx) || ctx || OID || PH(M)`
  through `slh_sign_internal`. Signature byte equality differentially
  pins the construction.
- Deterministic adversarial malformed-input suite (Wycheproof has no
  SLH-DSA coverage, so none is claimed): single-bit flips across the
  `R` prefix, FORS signature and hypertree paths, mutated public key
  and message, truncated/overlong public key / secret key / signature
  rejection without panics (with a valid secret-key passing
  control), context lengths 0 / 1 / 255 signed by both crates and
  empty vs non-empty context mismatch rejected both ways, 256-byte
  contexts rejected by both pure and HashSLH-DSA signers and
  verifiers including signatures over the wrapped length framing,
  pure vs HashSLH-DSA domain separation isolated to the single
  domain byte, and cross-`scheme_id` (`0x01` vs `0x02`) mismatch.
  Every rejection must happen identically in both implementations.
