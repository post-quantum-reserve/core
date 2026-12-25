# Off-Node drand `quicknet` Signature Verifier (`tools/genesis-beacon/drand.py`)

Offline, zero-dependency Python 3 verifier for the League of Entropy `quicknet` BLS12-381 signature used in the deterministic genesis beacon ([`rfcs/specs/wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) Section 6.1, Step 4).

Layer-1 consensus nodes (`crates/node`) hold no elliptic-curve code and verify only the pinned `expected_genesis_id`. During launch preparation, operators run `drand.py` off-node on caller-supplied round data to check the 48-byte G1 signature and derive the 32-byte `drand_randomness_32B` digest.

## What This Tool Proves (and What It Does Not)

- **Proves only that the drand `quicknet` group signed the round:** A successful exit (`0`, `"signature_verified": true`) proves **only** that the 48-byte compressed BLS12-381 G1 signature is a valid `bls-unchained-g1-rfc9380` signature over `SHA-256(round.to_bytes(8, "big"))` under the pinned 96-byte `quicknet` G2 group key (whose `Info.Hash()` matches `chain_hash = 52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`), and that `randomness` equals `SHA-256(signature_48B)`.
- **Does not prove unbiased randomness on its own or full launch readiness:** Threshold BLS on BLS12-381 could be precomputed by a colluding drand quorum or forged by a Shor-capable adversary. As [`rfcs/specs/wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) Section 6.1 explains, genesis unpredictability relies on mixing **two** independent future beacons (Bitcoin block `H_btc` and drand round `R_launch`). This script does not check which round a launch manifest pinned, does not verify Bitcoin headers, and does not compute `expected_genesis_id`.
- **Offline and verify-only:** Uses only the Python 3 standard library, opens no network connections, and implements verification only (no signing or key generation).

## How to Run

Pass the round number (`1 <= N <= 2^64 - 1`) and the 48-byte compressed G1 signature in hexadecimal (96 hex characters):

```bash
python3 tools/genesis-beacon/drand.py \
  --round 1000 \
  --signature b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e39
```

On success (exit code `0`), it prints JSON to `stdout`:

```json
{
  "round": 1000,
  "signature_verified": true,
  "randomness": "fe290beca10872ef2fb164d2aa4442de4566183ec51c56ff3cd603d930e54fdd"
}
```

On invalid arguments, malformed point encodings (wrong byte length, wrong ZCash flag bits, coordinate not below field prime `p`, point off the curve, point outside the prime-order subgroup, or point at infinity), or a failed pairing check, it prints `Error: <reason>` to `stderr` without a traceback and exits non-zero (`1`).

Run the deterministic unit test suite with:

```bash
python3 -m unittest discover -s tools/genesis-beacon -p 'test_drand.py' -v
```

## Sources Used

1. **Consensus launch specification:** [`rfcs/specs/wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md), Section 6.1, Step 4 (`chain_hash`, genesis timestamp `1692803367`, period `3 s`, scheme `bls-unchained-g1-rfc9380`, `SHA-256(R_launch.to_be_bytes())`, and `drand_randomness_32B = SHA-256(signature_48B)`).
2. **RFC 9380 — *Hashing to Elliptic Curves* (IRTF CFRG, August 2023, `https://www.rfc-editor.org/rfc/rfc9380.txt`):**
   - Section 3 (`hash_to_curve`), Section 4 & Section 4.1 (`inv0`, `is_square`, `sgn0_m_eq_1`), Section 5.2 (`hash_to_field`), Section 5.3.1 (`expand_message_xmd`), Section 6.6.2 & Section 6.6.3 (Simplified SWU and `AB == 0` isogeny composition), Section 7 (`clear_cofactor`), Section 8.8.1 (`BLS12381G1_XMD:SHA-256_SSWU_RO_`), Appendix E.2 (11-isogeny rational map for BLS12-381 G1), Appendix I.1 & Appendix I.3 (`sqrt_3mod4`, `sqrt_9mod16`), and Appendix J.9.1 (test vectors).
3. **IETF BLS Signature Internet-Draft — `draft-irtf-cfrg-bls-signature-05` (*BLS Signatures*, June 2022, `https://www.ietf.org/archive/id/draft-irtf-cfrg-bls-signature-05.txt`):**
   - Section 1.3 (group primitives and `[r]P == O` subgroup check), Section 2.2 (minimal-signature-size parameters), Section 2.5 (`KeyValidate`), Section 2.7 (`CoreVerify`), Section 4.2.1 (`BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_` ciphersuite and domain separation tag), and Appendix A (BLS12-381 instantiation).
4. **IETF Pairing-Friendly Curves Internet-Draft — `draft-irtf-cfrg-pairing-friendly-curves-11` (*Pairing-Friendly Curves*, November 2022, `https://www.ietf.org/archive/id/draft-irtf-cfrg-pairing-friendly-curves-11.txt`) & ZCash BLS12-381 Serialization Specification:**
   - Section 2.2, Section 2.4, Section 2.5, and Section 4.2.1 (BLS12-381 parameters, extension field tower `GF(p^2)` / `GF(p^6)` / `GF(p^12)`, and M-type sextic twist `E'`), Appendix A & Appendix A.2 (`Line_function` and Optimal Ate Pairing over Barreto-Lynn-Scott curves), Appendix B (`BLS12_381` Optimal Ate Pairing test vector), and Appendix C, C.1 & C.2 (ZCash compressed point metadata flags and deserialization, enforcing canonical coordinates `< p`).
5. **League of Entropy drand Documentation & Public Relays:**
   - drand Protocol Specification (`https://docs.drand.love/docs/specification/`, Root of trust `Info.Hash()` canonical chain hash definition and unchained round message digest).
   - Official `quicknet` mainnet launch announcement (`https://docs.drand.love/blog/2023/10/16/quicknet-is-live/`), providing the pinned 96-byte `public_key`, `period = 3`, `genesis_time = 1692803367`, `groupHash`, `hash`, `schemeID`, and `beaconID` (plus `quicknet-t` chain-hash vector).
   - Independent public drand HTTP API relays (`https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/info` and `https://drand.cloudflare.com/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/info`, and `/public/{1,2,1000,100000,1000000,10000000}` for the pinned group key cross-check and six real round vectors in `test_drand.py`).
