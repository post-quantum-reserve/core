# aegis-qr

QR transport for the Aegis phone verifier ([`aegis/phone-verifier.md`](../../aegis/phone-verifier.md) §3.1, Relay mode). It turns the text of scanned QR frames into PSBT or transaction bytes, and PSBT bytes into frames for the signer to scan.

It decides nothing about safety. Every payload it returns goes to the checker (`aegis-check`), which parses the bytes itself and decides MATCH, WAIT, HOLD or REJECT. A bug here can make a scan fail, or hand the checker bytes it then refuses. It cannot turn a bad payment into MATCH.

## Formats

| Format | Read | Write | Used by |
| --- | --- | --- | --- |
| BC-UR `crypto-psbt` (and `psbt`), single frame or multipart fountain | yes | `crypto-psbt` | Sparrow, Keystone, Jade, SeedSigner, Passport, Nunchuk |
| BBQr `H` (hex), `2` (Base32), `Z` (raw deflate + Base32) | all three | `H`, `2` | Coldcard Q |
| Bare hex (PSBT or transaction) or Base64 PSBT, one frame | yes | no | signers that show a short signed result as one QR |

This follows the default for spec open question 3 in the v1 build map: BC-UR first, BBQr next. The writer does not produce BBQr `Z`, because a general deflate stream may reference further back than the 1 KiB window (`wbits = 10`) that BBQr receivers allocate.

`UR:` account exports (`crypto-account`, `crypto-hdkey`) for enrollment (§4.1) are not here yet.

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

- UR: the scheme, type (`[a-z0-9-]`) and `seqNum-seqLen` field are checked; the sequence in the path must equal the one inside the part; bytewords checksums are verified; CBOR must be deterministic (shortest heads, definite lengths, no trailing bytes). Every part must agree with the first on fragment count, message length, checksum and fragment size, and those must be consistent with each other.
- BBQr: the header is parsed exactly; every frame shares the first six header characters; every frame but the last has the same length; each frame decodes to whole bytes on its own; hex must be upper case; Base32 must be canonical (zero padding bits); a duplicate frame must be identical.
- Bounds: decoded messages at most 4 MiB (`MAX_MESSAGE_LEN`); a BBQr series is refused as soon as its stored text exceeds what 4 MiB needs (for `Z`, a stored-block deflate stream of 4 MiB in blocks as small as BBQr's 1 KiB window allows, the most a zlib encoder emits; a deliberately inflated stream, such as fixed-Huffman literals for high bytes, is refused even if it would inflate to 4 MiB or less, and an encoder has no reason to send one since BBQr uses `Z` only when it shrinks the data), before it completes; at most 2,048 fountain fragments (the encoder grows fragments past the requested size when a message would need more, and refuses CBOR over 4 MiB, so a UR PSBT is at most 4 MiB minus its 5-byte CBOR head); at most 2,048 unsolved mixed parts holding at most 16 MiB, counting both data and fragment-index keys (further mixed parts are dropped, which only slows an honest scan). `Z` data is inflated with the same 4 MiB limit, so a compressed bomb is refused.
- BBQr has no series id or whole-file checksum, so frames of two BBQr files with the same header prefix and frame size can combine into one payload. Call `Scanner::reset()` when a scan times out, loses its target or fails with `BbqrError::Mismatch`. (BC-UR binds every frame to the message length and CRC-32.)
- A frame refused before its series completes keeps the progress made so far. A series that completes but is refused (bad checksum, unsupported UR type, wrong kind, size) is dropped, so the next frame starts a fresh scan.
- `next_double` follows the reference and can return exactly 1.0; every index derived from it is clamped to the last valid index, which leaves the published vectors unchanged.
- `no_std` with `alloc`, `#![forbid(unsafe_code)]`. `cargo build -p aegis-qr --target thumbv7em-none-eabihf` succeeded locally on the PR's head; CI does not build that target yet.

The fountain code uses `f64`, because BCR-2024-001 defines its degree sampler in IEEE-754 doubles and encoder and decoder must agree bit for bit. This is transport code, outside consensus and outside the checker, so the repository's float ban for consensus code (L003) does not apply. The spec vectors pin the arithmetic.

## Tests and where the expected values come from

| Test file | Expected values |
| --- | --- |
| `tests/spec.rs` | [BCR-2024-001](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2024-001-multipart-ur.md) component vectors (CRC-32, Xoshiro256**, sampler, degree chooser, shuffle, fragment chooser, part CBOR, 20 encoder parts); [BCR-2020-012](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-012-bytewords.md) and [BCR-2020-005](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md) examples; the bc-ur reference implementation's UR interoperability vectors (single part and 20 multipart frames), which BCR-2020-005 requires compliant codecs to pass. Data in `tests/support/spec_vectors.rs`. |
| `tests/transport.rs` | BBQr series in `tests/data/bbqr_vectors.txt`, generated by `tests/data/gen_bbqr_vectors.py` with Python's standard `zlib` and `base64`, following Coinkite's public-domain reference. The input is a valid BIP 371 PSBT from `aegis-check`'s BIP vector file. Plus lossy and shuffled scans, refusals, a deflate bomb, and 3,000 hostile frame sequences that must not panic. |

## Dependencies

`sha2` 0.10 (MIT OR Apache-2.0) seeds the fountain PRNG, as the spec requires. `miniz_oxide` 0.8 (MIT OR Zlib OR Apache-2.0) with its dependency `adler2` (0BSD OR MIT OR Apache-2.0) inflates BBQr `Z` data. Each offers a licence in the [`deny.toml`](../../deny.toml) allowlist (CI gate G0 runs `cargo deny check licenses`).

## Provenance

Written from the published specifications above, including the Swift excerpts that BCR-2024-001 gives as pseudocode for the consensus stack (they fix the arithmetic both ends must share). No code was taken from the reference implementations (URKit, bc-ur, Coinkite's BBQr library); only their published test vectors are used, as data.
