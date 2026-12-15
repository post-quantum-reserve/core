# From unsigned Bitcoin bytes to a proposed Trezor handoff

Draft for [#222](https://github.com/post-quantum-reserve/core/issues/222), [#219](https://github.com/post-quantum-reserve/core/issues/219) and [#227](https://github.com/post-quantum-reserve/core/issues/227).

**The goal is to hand the owner's intended payment to a Trezor.** This Lean model starts at the original unsigned transaction payload. It prepares a plan only after checking its outpoint and the [decoded policy](../intent/README.md). The modeled answer for recipient output zero must carry the amount and script from both the independent instruction and the reviewed bytes. The complete set of current-transaction answers uniquely determines those bytes.

This is a conditional theorem about a specification. There is no hardware connection, signing permission, signed transaction, executable decoder proof or measured comparison with Suite.

## Supported payload

Use the AP01 payload of the [draft architecture](https://github.com/post-quantum-reserve/core/pull/224). Supply the original unsigned, non-witness serialization. Framing, PSBT maps, witnesses and device messages lie outside this decoder. See the [transaction reference](https://developer.bitcoin.org/reference/transactions.html), [BIP 141](https://bips.dev/141/) and [BIP 174](https://bips.dev/174/). These additional profile restrictions are local design choices. Failure means unsupported or malformed for this experiment.

| Zero-based offset | Bytes | Interpretation |
| --- | --- | --- |
| 0 | 4 + 1 | Version 2 little-endian and exactly one input |
| 5 | 32 + 4 | Previous transaction ID in wire order and little-endian output index |
| 41 | 1 + 4 | Empty scriptSig and final sequence |
| 46 | 1 | One or two outputs |
| 47 | 8 | Recipient satoshis, little-endian |
| 55 | 1 + 22 | Length 22 and script 00 14 followed by 20 program bytes |
| 78, if present | 8 + 1 + 22 | Second output in the same format |
| 78 or 109 | 4 | Zero locktime and end of input |

The script is compared as a 176-bit value in byte order, preserving the leading zero by fixed width. No hashing or address rendering occurs here. Every output must be positive, each value and the sum at most 2,100,000,000,000,000 satoshis. The two programs must differ. All counts and lengths have canonical one-byte encodings. The first output is always the external recipient. The second, if present, requires separate ownership evidence before preparation. Swapping outputs does not trigger a search for the preferred order.

## Proof map

| File | What is checked |
| --- | --- |
| [Wire.lean](Wire.lean) | For arbitrary byte lists and records, decoding succeeds exactly when the record satisfies the profile and re-encodes to the entire input. Valid encodings are injective. Length and count agree. No proper prefix or nonempty extension of an accepted payload is accepted. Offset theorems connect the decoded fields to raw slices, including all 22 recipient script bytes. |
| [Receipt.lean](Receipt.lean) | Unsupported input yields no report. An unexpected outpoint stops before applying its funding evidence. When a report exists, a different recipient script forces rejection. MATCH implies independent evidence and agreement on network, outpoint, amount and raw recipient script. |
| [Handoff.lean](Handoff.lean) | A plan exists exactly under the stated encoding, outpoint, funding and policy conditions. The same plan cannot arise from different bytes. A second output needs positive evidence for its exact script. The recipient answer equals the owner's instruction and the raw amount and script. |
| [Agreement.lean](Agreement.lean) | Across two successful preparations, equality of the four modeled answers implies equality of the plans and the unsigned payloads, even across different evidence and instructions. The fourth observation is absence for a single output. This proves uniqueness given complete observations. It does not establish that a real session obtains them. |
| [Vectors.lean](Vectors.lean) | Literal fixtures prepared separately with Python struct packing, using asymmetric byte patterns and index 0x01020304. Check both successful lengths, wrong recipient, known fee with unknown debit, missing evidence, wrong outpoint, lower cap and thirteen malformed or out-of-profile cases. |

The parser reads provisional slices, then validates the candidate and compares its full serialization to the original input. Short reads cannot be silently padded. Completeness checks every valid record, so a reader that always refuses would fail the theorem. The encoder defines the wire specification. Review it independently against Bitcoin serialization. These are same-author fixtures and proofs.

## Where the guarantee stops

The caller must establish that the instruction is authentic, current and permits this change policy. It must independently verify the network, the referenced previous transaction and unspent output, its native input type and owner, and the association of the change script with the owner. The supplied evidence is trusted. A transaction identifier alone establishes none of this. Input provenance, address derivation, dust and fee-rate policy, consensus validity, session freshness and UI integrity are outside this model.

The [Trezor signing protocol](https://docs.trezor.io/trezor-firmware/common/bitcoin-signing.html) exchanges metadata and multiple requests and responses. The semantic answer here contains a script. A real adapter must establish that the address sent for a recipient and the derivation path used for change produce those very scripts. It must also bind previous-transaction requests, byte order, input paths, signature scope and every repeated request to one immutable authorized plan. The Plan type is a public mathematical record. Only values with a successful preparation premise have the stated guarantee. Nothing here prevents other software from constructing a record or sending different bytes.

[#227](https://github.com/post-quantum-reserve/core/issues/227) owns that protocol refinement. Keep physical confirmation and independent signed-result verification as separate obligations. A signature may be released before the session finishes.

## Replay

Run [the isolated replay](../README.md#rebuild-in-isolation). Each module compiles with warnings treated as errors. The script checks exact axiom lists, exports the named proofs and invokes leanchecker and con-ron in verified mode. No new toolchain or consensus change. The earlier DeepMind AArch64 proofs cover arithmetic images only. A second operator, independent specification comparison and a different transaction implementation are still needed.
