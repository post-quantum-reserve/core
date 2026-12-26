# aegis-qr

QR transport for the Aegis phone verifier ([`aegis/phone-verifier.md`](../../aegis/phone-verifier.md) §3.1, Relay mode). It turns the text of scanned QR frames into PSBT or transaction bytes, and PSBT bytes into frames for the signer to scan.

It decides nothing about safety. Every payload it returns goes to the checker (`aegis-check`), which parses the bytes itself and decides MATCH, WAIT, HOLD or REJECT. A bug here can make a scan fail, or hand the checker bytes it then refuses. It cannot turn a bad payment into MATCH.

## Formats

| Format | Read | Write | Used by |
| --- | --- | --- | --- |
| BC-UR `crypto-psbt` (and `psbt`), single frame or multipart fountain | yes | `crypto-psbt` | Sparrow, Keystone, Jade, SeedSigner, Passport, Nunchuk |
| BBQr `H` (hex), `2` (Base32), `Z` (raw deflate + Base32); file types `P` (PSBT), `T` (transaction) and `U` (UTF-8 text, §4.5 backup check via `BbqrDecoder::for_text`) | all three | `H`, `2` | Coldcard Q |
| Bare hex (PSBT or transaction) or Base64 PSBT, one frame | yes | no | signers that show a short signed result as one QR |
| BC-UR `crypto-account` / `account-descriptor`, `crypto-output` / `output-descriptor`, `crypto-hdkey` / `hdkey` (§4.1 enrollment, via `AccountScanner`) | yes | no | Keystone, Jade, SeedSigner, Passport, Sparrow |
| BIP 21 `bitcoin:<address>?amount=<btc>&...` payment requests (§5.2, via `bip21::parse_bip21`) | yes | no | payment invoices scanned with the phone camera |

This follows the default for spec open question 3 in the v1 build map: BC-UR first, BBQr next. The writer does not produce BBQr `Z`, because a general deflate stream may reference further back than the 1 KiB window (`wbits = 10`) that BBQr receivers allocate.

`AccountScanner` is separate from `Scanner`: payment scans continue to refuse account-export URs on the first frame, and enrollment scans refuse PSBTs. Likewise `BbqrDecoder::new()` (used by `Scanner`) accepts only `P` and `T` and refuses `U` on the first frame, while `BbqrDecoder::for_text()` accepts only `U`. `account` rejects private/master keys (`is-master`, `is-private`, 32-byte raw or `0x00`-prefixed secret keys in both `crypto-hdkey` and bundled `crypto-eckey` entries), non-Bitcoin SLIP-44 coin types across both `AccountScanner` and `HdKey`, key data that is not a point on secp256k1, `origin.depth < origin.components.len()` (`HdKey::to_xpub` and enrollment also refuse a greater depth), non-canonical origin paths outside `m/purpose'/coin'/account'`, child derivation templates other than the two-branch `<0;1>/*` / `[0,1]/*` (single-branch `0/*` and empty templates included, because `aegis-check` derives both branches), double-multipath `@0/<0;1>/*` + `hdkey.children`, invalid BIP 380 `#checksum` suffixes, mixed-network or duplicate-script bundles, and conflicting duplicate fingerprints or network tags (`L-261216-b35j`). `bip21` converts decimal BTC amounts to integer satoshis without floating-point operations (`L003`), restricts addresses to Base58 or single-case Bech32 characters, matches and deduplicates query parameter keys ASCII-case-insensitively, refuses `req-*` unknown required parameters and control, BiDi-override and U+2028/U+2029 line-separator escapes, and enforces `1 ..= 2,100,000,000_000_000` sats.

## Interface

```rust
let mut scanner = aegis_qr::Scanner::new();
for frame in camera_frames {
    match scanner.receive(&frame)? {
        Progress::Incomplete { received, expected } => show_progress(received, expected),
        Progress::Complete(Payload::Psbt(bytes)) => return check(bytes),
        Progress::Complete(Payload::Transaction(bytes)) => return check_signed(bytes),
    }
}

let mut out = aegis_qr::ur::UrEncoder::psbt(&rebuilt_psbt, 200)?;
loop { show_qr(&out.next_part_qr()); }
```

A refused frame returns an error; see Strictness for when progress is kept. A frame in a different format from the scan in progress is refused (`FormatChanged`).

## Strictness and bounds

- UR: the scheme, type (`[a-z0-9-]`) and `seqNum-seqLen` field are checked; the sequence in the path must equal the one inside the part; bytewords checksums are verified; CBOR must be deterministic (shortest heads, definite lengths, strictly increasing map keys, no trailing bytes). Every part must agree with the first on fragment count, message length, checksum and fragment size, and those must be consistent with each other.
- BBQr: the header is parsed exactly; every frame shares the first six header characters; every frame but the last has the same length; each frame decodes to whole bytes on its own; hex must be upper case; Base32 must be canonical (zero padding bits); a duplicate frame must be identical.
- Bounds: decoded messages at most 4 MiB (`MAX_MESSAGE_LEN`); a BBQr series is refused as soon as its stored text exceeds what 4 MiB needs (for `Z`, a stored-block deflate stream of 4 MiB in blocks as small as BBQr's 1 KiB window allows, the most a zlib encoder emits; a deliberately inflated stream, such as fixed-Huffman literals for high bytes, is refused even if it would inflate to 4 MiB or less, and an encoder has no reason to send one since BBQr uses `Z` only when it shrinks the data), before it completes; at most 2,048 fountain fragments (the encoder grows fragments past the requested size when a message would need more, and refuses CBOR over 4 MiB, so a UR PSBT is at most 4 MiB minus its 5-byte CBOR head); at most 2,048 unsolved mixed parts holding at most 16 MiB, counting both data and fragment-index keys (further mixed parts are dropped, which only slows an honest scan). `Z` data is inflated with the same 4 MiB limit, so a compressed bomb is refused. BIP 21 URIs are bounded to 4,096 bytes (`MAX_BIP21_LEN`).
- BBQr has no series id or whole-file checksum, so frames of two BBQr files with the same header prefix and frame size can combine into one payload. Call `Scanner::reset()` when a scan times out, loses its target or fails with `BbqrError::Mismatch`. (BC-UR binds every frame to the message length and CRC-32.)
- A frame refused before its series completes keeps the progress made so far. A series that completes but is refused (bad checksum, unsupported UR type, wrong kind, size) is dropped, so the next frame starts a fresh scan. A BBQr frame that cannot belong to the file being scanned also drops the scan.
- BBQr `Z`: the deflate stream must end where the last frame ends. Bytes after it are refused.
- `descriptor` reads an account written as text, one line or a receive and a change line. The app and the command line use the same reader.
- `next_double` follows the reference and can return exactly 1.0; every index derived from it is clamped to the last valid index, which leaves the published vectors unchanged.
- `no_std` with `alloc`, `#![forbid(unsafe_code)]`. `cargo build -p aegis-qr --target thumbv7em-none-eabihf` succeeded locally on the PR's head; CI does not build that target yet.

The fountain code uses `f64`, because BCR-2024-001 defines its degree sampler in IEEE-754 doubles and encoder and decoder must agree bit for bit. This is transport code, outside consensus and outside the checker, so the repository's float ban for consensus code (L003) does not apply. The spec vectors pin the arithmetic.

## Tests and where the expected values come from

| Test file | Expected values |
| --- | --- |
| `tests/spec.rs` | [BCR-2024-001](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2024-001-multipart-ur.md) component vectors (CRC-32, Xoshiro256**, sampler, degree chooser, shuffle, fragment chooser, part CBOR, 20 encoder parts); [BCR-2020-012](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-012-bytewords.md) and [BCR-2020-005](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md) examples; the bc-ur reference implementation's UR interoperability vectors (single part and 20 multipart frames), which BCR-2020-005 requires compliant codecs to pass. Data in `tests/support/spec_vectors.rs`. |
| `tests/transport.rs` | BBQr series in `tests/data/bbqr_vectors.txt`, generated by `tests/data/gen_bbqr_vectors.py` with Python's standard `zlib` and `base64`, following Coinkite's public-domain reference. The input is a valid BIP 371 PSBT from `aegis-check`'s BIP vector file. Plus lossy and shuffled scans, refusals, a deflate bomb, and 3,000 hostile frame sequences that must not panic. |
| `tests/bbqr_text.rs` | BBQr `U` (UTF-8 text) series generated with Python's standard `zlib` (`wbits = -10`) and `base64` from the single-signature descriptor examples published in Coldcard's documentation (`0f056943`), covering `H`, `2` and `Z`, single- and multi-frame scans, out-of-order frames, isolation between `BbqrDecoder::new()` / `Scanner` and `BbqrDecoder::for_text()`, and decoder kind preservation across reset. |
| `tests/descriptor.rs` | Good and bad ways to write the BIP 84 test vector's account, in `tests/data/descriptors.json`. The verdicts follow [the specification, §4.1](../../aegis/phone-verifier.md#41-account); the other key prefixes were computed in Python. `aegis-jni` and `aegis-cli` run the same file. |
| `tests/account_bip21.rs` | Published vectors from [BCR-2020-007](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-007-hdkey.md) (`hdkey` master private key refusal + testnet `tpub` reconstruction), [BCR-2020-010](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-010-output-desc.md) (1-of-2 P2WSH multisig refusal), [BCR-2020-015](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-015-account.md) (`ur:crypto-account` 7-descriptor vector reproducing all four published single-key descriptors), [BCR-2023-019](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2023-019-account-descriptor.md) (`ur:account-descriptor` v2 vector), [BIP 21](https://github.com/bitcoin/bips/blob/master/bip-0021.mediawiki) URI examples plus `n-1 / n / n+1` satoshi and decimal boundaries. The `#checksum` function is checked by unit tests in `src/account.rs` against the [BIP 380](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki) test-vector cases, plus `#`, `"` and `\` cases whose expected values come from an independent Python implementation of BIP 380's specification. |

## Dependencies

`sha2` 0.10 (MIT OR Apache-2.0) seeds the fountain PRNG, as the spec requires. `miniz_oxide` 0.8 (MIT OR Zlib OR Apache-2.0) with its dependency `adler2` (0BSD OR MIT OR Apache-2.0) inflates BBQr `Z` data. `k256` 0.13 (MIT OR Apache-2.0, `arithmetic` feature only) checks that an exported Bitcoin public key is a point on secp256k1; `aegis-check` already uses it, and its README explains why that is outside Constitution §2.1. Each, with its own dependencies, offers a licence in the [`deny.toml`](../../deny.toml) allowlist (CI gate G0 runs `cargo deny check licenses`).

## Provenance

Written from the published specifications above, including the Swift excerpts that BCR-2024-001 gives as pseudocode for the consensus stack (they fix the arithmetic both ends must share). No code was taken from the reference implementations (URKit, bc-ur, Coinkite's BBQr library); only their published test vectors are used, as data.
