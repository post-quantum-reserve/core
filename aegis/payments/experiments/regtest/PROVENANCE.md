# Trezor codec provenance record

This file records what is known about where the regtest harness's Trezor wire
code came from. It covers [`wire.py`](wire.py), the `Exchange` class in
[`adapter.py`](adapter.py) and [`emulator.py`](emulator.py). It replaces the earlier "clean-room, zero exposure"
attestation, which the code itself contradicts (see below).

## What the code is

* `wire.py` `fields`, `path`, `decode`, `packets`, `receive`: a narrow
  protobuf subset (wire types 0 and 2, canonical varints below 2^64, field
  numbers 1 to 2^29 - 1) and 64-byte `?##` HIDv1 framing (payload at most
  4096 bytes).
* `wire.py` `build_tx_table`: builds the `SignTx` header and a fixed table
  from `(request_type, request_details)` to `TxAck` reply bytes, before
  `SignTx` is sent.
* `adapter.py` `Exchange`: answers each `TxRequest` from that table, at most
  64 requests, and collects signatures and serialized chunks.
* `emulator.py`: starts a pinned external T2T1 emulator, loads a throwaway
  seed, and asks it for public keys and addresses over loopback UDP, using the
  `wire.py` codec.

## History

| Commit | Change | Assisted by |
| --- | --- | --- |
| `bccd673` | First recordings, made with `trezorlib` (LGPL) and `python-bitcoinlib` installed | OpenAI Codex (GPT-6) |
| `f06816b` | Removed both LGPL packages. Added the first `wire.py`, `adapter.table`/`Exchange` and `emulator.py` | OpenAI Codex (GPT-6) |
| `5a23600` | Rewrote `wire.py` and moved `adapter.table` into `wire.build_tx_table`, described as a clean-room rebuild in session `5aec8ddcf9d8e4b48d2addf2858c2267` | Antigravity (Gemini 3.1 Pro) |
| `b37b83c` | Added the field-number upper bound in `decode`, the `pre_sign` gate inside `adapter.sign`, and an interface-facts docstring on `emulator.py` (code otherwise unchanged) | Antigravity (Gemini 3.1 Pro) |

Whether the `f06816b` session read `trezorlib` source is not recorded. That
package was installed in the environment that made the recordings.

## What is known about the `5a23600` rebuild

* **The brief is not available.** The behavioural specification given to
  session `5aec8ddcf9d8e4b48d2addf2858c2267` is not in this repository, in
  the PR #233 description, comments or review threads, or in any other
  branch, and the maintainer's records searched on 2026-12-16 do not hold it.
  Neither is the session transcript. Nobody can check what the implementer
  was shown.
* **`build_tx_table` follows the earlier `adapter.table` closely.** Compare
  `git show f06816b:aegis/payments/experiments/regtest/adapter.py` with
  `wire.py` `build_tx_table`. Both use the same row keys and the same field order in
  every submessage, including the same optional default-zero fields
  (`(11,0),(12,0),(13,1)` in the header, `(9,0)` in the previous-transaction
  metadata, `(6,0),(20,0)` on previous inputs, `(20,0)` on spending inputs).
  Both raise the same internal error text, `fixture funding` (`f06816b`
  `adapter.py:30`, and `build_tx_table` in `wire.py`). A specification of public interface facts
  and recorded bytes would not contain that string. So either the brief
  included the earlier code, or the implementer saw it.
* **The framing and varint functions were rewritten.** They add stricter
  input checks and use a different structure. They keep the earlier function
  names and argument order (`fields(*pairs)`, `path(tag, indices)`,
  `decode(body, skip)`, `packets(kind, body)`, `receive(next_packet)`), so the
  implementer was given at least the earlier interface.
* **`Exchange` was not rebuilt.** It is unchanged since `f06816b`. The
  separate module-level `adapter.sign` changed only to run `pre_sign` and
  `Decision.before_sign` before signing.
* **`emulator.py` was not rebuilt either.** Its code is unchanged since
  `f06816b`; `b37b83c` added only a docstring.

The "zero exposure to prior codec code" claim was therefore inaccurate and has
been withdrawn. The commit message of `5a23600` still carries it and cannot be
changed. This file supersedes it.

## What the code depends on

Every value the codec and harness put on the wire is a public interface fact
or a byte in the committed recordings:

* **Message IDs:** `Initialize=0`, `Success=2`, `Failure=3`,
  `GetPublicKey=11`, `PublicKey=12`, `LoadDevice=13`, `SignTx=15`,
  `Features=17`, `TxRequest=21`, `TxAck=22`, `ButtonRequest=26`,
  `ButtonAck=27`, `GetAddress=29`, `Address=30`, `DebugLinkDecision=100`,
  from the public
  [`common/protob`](https://github.com/trezor/trezor-firmware/tree/core/v2.10.0/common/protob)
  definitions at `core/v2.10.0`.
* **Field numbers and enum values:** `SignTx` 1–5, 11–13; `TxRequest` 1–3, its
  `RequestType` values 0–3, details fields 1–2 and serialized fields 1–3; `TxAck` wrapper field 1 and inner fields 2, 3
  and 5; `TxInput` 1–3, 5, 6, 8, 20; `TxOutput` 1–4; `PrevTx` 1, 4, 6, 7, 9;
  `PrevInput` 2–5; `PrevOutput` 1–2; `InputScriptType.SPENDWITNESS=3`;
  `OutputScriptType.PAYTOADDRESS=0` and `PAYTOWITNESS=4`. All are in
  `messages-bitcoin.proto` at `core/v2.10.0`. Fields 6 and 20 on previous
  inputs (`build_tx_table`) are not part of `PrevInput`; they are there
  because the recordings contain them, and replay requires byte equality.
* **Fields used by `emulator.py`:** `GetPublicKey` 1, 4, 5, 6, `PublicKey` 2,
  `GetAddress` 1, 2, 5 and `Address` 1 (`messages-bitcoin.proto`);
  `Features` 2, 3, 4, 12, with 30 skipped, and `LoadDevice` 1, 6
  (`messages-management.proto`); `DebugLinkDecision` 1 with
  `DebugButton.YES=1` (`messages-debug.proto`). The launch flags,
  `TREZOR_*` environment variables and UDP ports 23941/23942 are documented
  emulator interface facts.
* **Recorded bytes:** `adapter.check` requires the `SignTx` header and every
  `TxAck` the table produces to equal, byte for byte, the host packets in
  `one.json` (14 requests), `fixture.json` (25) and `three.json` (38). So the
  table's output for these shapes is fixed by the recordings, not chosen by
  the code.

What is not fixed by those facts is the Python itself: names, control flow and
layout of about 130 lines in `build_tx_table` and `Exchange`, and about 80
lines in `emulator.py`. That part follows the `f06816b` code, whose own
exposure to `trezorlib` source is unrecorded.

## Maintainer determination

**Status: DRAFT. Not made. Awaiting Richard (@richardmentormatch).**

> As maintainer, I determine that `wire.py`, `adapter.py` `Exchange` and
> `emulator.py` in `aegis/payments/experiments/regtest/` comply with
> Constitution §3.1. This is not a test-tooling exception and not a
> clean-room claim. The ground is that this code is not derived from
> copyleft work:
>
> 1. No `trezorlib` or `trezor-firmware` source text is copied. Nothing in
>    these files has been shown to come from either.
> 2. Every value the code encodes or accepts is a public interface fact: the
>    Trezor message IDs, protobuf field numbers and enum values listed above,
>    from the published `core/v2.10.0` protobuf definitions, the protobuf and
>    HIDv1 wire formats, and the documented emulator launch interface.
> 3. For every supported transaction, the bytes the code sends are the host
>    side of the committed recordings, checked byte for byte by
>    `adapter.check`. The remaining structure, a table builder, a request
>    loop and a UDP client, is dictated by that interface, not taken from
>    copyleft internals.
>
> This record does not claim a clean-room process: the `5a23600` brief is not
> available, that rebuild followed the earlier code, and whether the
> `f06816b` session read `trezorlib` source is unrecorded. If evidence of
> copied copyleft text appears, this determination lapses and the affected
> code must be removed or rebuilt from a committed brief.
>
> As a further safeguard, Aegis product code must not import or copy these
> files. A product codec needs its own record, with its brief committed
> before implementation.
>
> Signed: _pending_ (@richardmentormatch, date)

To make the determination, replace the status line with
`Status: Made by @richardmentormatch on <date>` and fill in the signature line,
or post the same text as a PR comment from that account and link it here.
