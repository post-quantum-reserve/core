# crypto-diff

Differential cryptographic testing harness implementing the standardized-primitive
admission gate in `ARCHITECTURE.md` section 8(b) (#79 hashes, #85 SLH-DSA).

It cross-checks independent implementations of the admitted hash primitives so a
silent divergence in any one of them fails CI instead of reaching the wire:

| Primitive | Oracle | Compared against |
|---|---|---|
| SHA3-256 | `libcrux-sha3` (its makers mark 0.0.13 "pre-verification") | RustCrypto `sha3` |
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

### Vectors that fail exactly one check

`tests/slh_dsa_one_check.rs` adds 20 vectors, ten per parameter set, stored in
`tests/fixtures/slh_dsa_one_check.vec`. A corrupted signature fails several
checks at once, so it cannot show that a verifier makes any one of them. Each of
these vectors is right in every way but one, or sits at an edge that a verifier
must accept. The idea comes from note 000011, chapter 14, of
[anthropics/crypto-notes](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9)
(unreviewed research), which built such vectors for SHRINCS. These were built
here for FIPS 205 and come from no other source.

FIPS 205 verification is mostly recomputation. Its own checks are the signature
length, the context length, the reductions `idx_tree mod 2^54` and
`idx_leaf mod 2^9` (Algorithm 20 steps 12 and 13) and the final comparison with
`PK.root`. A port that gets the recomputation wrong rejects valid signatures,
which every valid vector catches. The vectors are:

| Vector | Verdict | Catches a verifier that |
|---|---|---|
| `valid-tree-above-32-bits` | accept | keeps `idx_tree` in 32 bits |
| `valid-dropped-bits-set` (the 9 bits the reductions drop are all 1) | accept | skips either reduction |
| `valid-leaf-first`, `valid-leaf-last` (`idx_leaf` 0 and 511) | accept | mishandles the first or last leaf of the bottom tree |
| `valid-fors-first`, `valid-fors-last` (FORS tree 0 leaf 0, tree 13 leaf 4095) | accept | mishandles the first or last FORS leaf |
| `invalid-leaf-not-reduced` (bottom tree signed at the unreduced 16-bit leaf) | reject | skips `idx_leaf mod 2^9` |
| `invalid-one-byte-long` | reject | reads only the first 7,856 bytes |
| `invalid-context-256` (signed under the framing whose length byte wrapped to 0) | reject | takes the context length mod 256 |
| `invalid-root-last-bit` (signed for a key whose `PK.root` has its last bit flipped) | reject | leaves the last byte out of the comparison with `PK.root` |

`tests/support/slh_model.rs` builds them. It is a FIPS 205 model of the two
parameter sets, written from the standard, that signs from the FORS and
hypertree components (neither crate exposes them) and hashes with `libcrux`,
which neither crate uses. It is not trusted as a reference:

- its honest signatures must equal both crates' deterministic signatures byte
  for byte (`model_signs_like_both_crates`);
- every vector must get its expected verdict from both crates and from the
  model, and the opposite verdict from the faulty verifier it names, which the
  model simulates (`vectors_get_the_same_verdict_everywhere`);
- the digest fields each vector claims (the leaf, the FORS index, the dropped
  bits) are recomputed from the stored signature, and the fixture is rebuilt and
  compared byte for byte on every run (`vectors_reach_the_edges_they_name`,
  `fixture_matches_the_model`). `SLH_DSA_ONE_CHECK_WRITE=1` rewrites it.

The valid edges were reached by choosing the randomizer `R`, which a verifier
cannot check. Edges that would need a chosen hash output, such as WOTS+ digits
that are all 0, are out of reach and are not covered.

### Third reference: executable FIPS 205 in Lean (#373)

`scripts/lean_fips205.sh` runs the SLH-DSA cases through the executable FIPS 205
of note 000014 of anthropics/crypto-notes, pinned at commit
`a9d52cd52f439085d5bcb306a8c318cd258878e9` (MIT or CC0). It is a clause-by-clause
transcription of the standard into Lean core, with a faster twin of each hash
function that is proved equal to its definition. The note is signed "By Claude",
so it was written by a model of the same family that wrote this change: it is
an independent transcription, not an independent author. The script fetches the pinned
commit, builds the note's own vector runner, writes the cases with
`scripts/slh_dsa_lean_vectors.py` and fails unless every line passes. No code or
vector from crypto-notes is copied into this repository.

The cases, with the verdicts `tests/slh_dsa.rs` requires of both Rust crates:

- all 24 cases of the trimmed ACVP subset: 4 keyGen, 8 sigGen (the Lean code
  signs them and must reproduce the bytes) and 12 sigVer, pure and pre-hash;
- 28 adversarial cases from `tests/slh_dsa.rs` that need no new signature, 14
  per set: the unchanged signature as a control, the eight bit flips, a changed `PK.root` and message, a signature one byte short
  and one byte long, and each set's signature checked under the other set;
- the 20 vectors of `tests/fixtures/slh_dsa_one_check.vec`.

Recorded run, 2026-12-23: Lean 4.36.0 (the note pins 4.34.1; a `lake` binary on
`PATH` without elan builds with the Lean that runs it), on a 4-core x86_64 cloud
VM. All 70 lines passed, so the Lean code agrees with both crates on every
case. That run had 18 one-check vectors; the two `invalid-root-last-bit`
vectors were added after review and the same runner passes all 20. The script took 2 minutes 24 seconds from a fresh fetch, most of it
building; the 70 lines take about 20 seconds, mostly the eight signatures.

Limits: the note is unreviewed research, not maintained software, and its
FIPS 205 module has no proof of equality with another specification. The
verification algorithms used here (Algorithms 4, 5, 8, 11, 13, 17, 20, 24 and
25, and the hash functions of sections 11.1 and 11.2.1) were read against
FIPS 205 step by step for this change; the rest of its
clause table (`lean/Standards/Fips205/clauses.tsv` in the note) was not. The
Lean reference does not run in CI: adding it would change
`.github/workflows/ci-gates.yml`, a G1-locked file. The note's extra vectors
from Botan, BoringSSL and CIRCL are not used; taking them from their original
sources needs a licence determination first.

### Mutation testing of both verifiers

Run 2026-12-23 on the same 4-core x86_64 VM, with `tools/mutate/mutate.py` of
anthropics/crypto-notes (note 000005, same commit) on cargo-mutants 27.1.0.
Both crates were vendored into a scratch copy of this workspace, added to its
`[workspace] members` and patched in with `[patch.crates-io]`; the config is
`scripts/slh_dsa_mutants.toml`. They must be workspace members, or `mutate.py`
lists far fewer mutants.
Signing, key generation and the 192/256-bit hash code were skipped, and about a
third of the remaining mutants were sampled. The kill test was the quick subset
of `tests/slh_dsa.rs` (ACVP sigVer, bit flips, malformed inputs), in release.

| Crate | Mutants | Killed | Same binary | Did not compile | Survived |
|---|---|---|---|---|---|
| slh-dsa 0.2.0 | 246 | 115 | 77 | 19 | 35 |
| fips205 0.5.0 | 360 | 170 | 65 | 20 | 104 (and 1 timeout) |

Every survivor was read. One was a real gap: deleting the length check in
slh-dsa's `Signature::try_from` (`signature_encoding.rs` line 84) makes any
signature shorter than 2,928 bytes (the randomizer plus the FORS part) panic in
`split_at` instead of being rejected. The malformed-length test now also feeds
0- and 15-byte signatures, which kills it. None of the others changes what the
pure SLH-DSA-128s verifier accepts. They fall into these groups:

- code that verification never runs: equality, encoding and hashing of key
  types, private-key parsing, key generation, PRFs and HMAC, `zeroize`, the
  parameter constants of other sets, and the `Verifier` trait, which the
  wrappers do not call;
- HashSLH-DSA only: the pre-hash OID table, digest lengths, `check_pre_hash`
  and the context bound of fips205's `hash_verify`. Nothing in the L1 uses
  pre-hash signing;
- equivalent mutants: masks applied twice, `(i - 1) / 2` against `i / 2` for odd
  `i`, a loop bound of `<=` where the counter never equals the bound, a length
  check behind an earlier one (`fors.rs` line 55, `hypertree.rs` line 49), and
  a `return false` that cannot be reached;
- two that are equivalent only in release, where an unsigned subtraction wraps
  instead of panicking.

Fifteen hand-written mutants (`scripts/slh_dsa_hand_mutants.toml`, run with
`scripts/slh_dsa_hand_mutants.py`) plant the faults the one-check vectors name.
Results after the short-signature cases and the root vectors were added:

| Fault | Quick subset | All of `tests/slh_dsa.rs` | One-check vectors alone |
|---|---|---|---|
| `idx_tree` not reduced, both crates | killed | killed | killed |
| `idx_tree` kept in 32 bits, both crates | killed | killed | killed |
| `idx_leaf` not reduced, both crates | killed | killed | killed |
| context length wraps (slh-dsa) or is not checked (fips205) | survived | killed | killed |
| `PK.root` compared on its first byte only, both crates | survived | killed | killed |
| `PK.root` compared on its first 15 bytes, both crates | survived | survived | killed |
| slh-dsa signature length not checked | killed | killed | survived |
| slh-dsa accepts a longer signature | survived | survived | survived |
| the fips205 wrapper reads the first 7,856 bytes | killed | killed | killed |

Random signatures set the dropped index bits often enough that the existing
suite already kills the index faults. The root compared on 15 bytes is the one
fault only the one-check vectors catch: a bit flip almost never leaves the
first 15 bytes of the root unchanged. The `invalid-root-last-bit` vectors are
signed for a key whose `PK.root` has its last bit flipped; `PK.root` is also an
input of `H_msg`, so every step of the recomputation is right for that key and
only the comparison's last byte differs. The vectors are a small deterministic
set that catches each named fault on its own, and another implementation, such
as the node's, can run them without either crate. The slh-dsa longer-signature
mutant is equivalent: `HypertreeSig::try_from` checks the length again. The
unchecked length is a panic, not a wrong verdict, so the vectors (which only
hold well-formed lengths besides one byte long) leave it to the malformed-length
test.
