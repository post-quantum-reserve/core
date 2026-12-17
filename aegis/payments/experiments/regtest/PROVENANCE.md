# Trezor codec provenance record

This file records what is known about where the regtest harness's Trezor wire
code came from, and the maintainer's Constitution §3.1 determination for it.
It replaces the earlier "clean-room, zero exposure" attestation, which the
code itself contradicts (see below).

## Scope

All Trezor wire handling in this directory:

* `wire.py`: `fields`, `path`, `decode`, `packets` and `receive` implement a
  narrow protobuf subset (wire types 0 and 2, canonical varints below 2^64,
  field numbers 1 to 2^29 - 1) and 64-byte `?##` HIDv1 framing (payload at
  most 4096 bytes). `build_tx_table` builds the `SignTx` header and a fixed
  table from `(request_type, request_details)` to `TxAck` reply bytes, before
  `SignTx` is sent.
* `adapter.py`: `table` is a thin wrapper around `build_tx_table`.
  `Exchange` answers each `TxRequest` from that table, at most 64 requests,
  and collects signatures and serialized chunks. `sign` runs the live
  `SignTx` (15) / `TxRequest` (21) / `TxAck` (22) loop. `check` replays the
  recorded HIDv1 packets, including `ButtonRequest` (26) / `ButtonAck` (27).
* `emulator.py`: starts a pinned external T2T1 emulator, loads a throwaway
  seed, and asks it for public keys and addresses over loopback UDP, using
  the `wire.py` codec.

## History

| Commit | Change | Assisted by |
| --- | --- | --- |
| `bccd673` | First recording (`fixture.json`), made by `run.py` calling `trezorlib` (LGPL) and `python-bitcoinlib` | OpenAI Codex (GPT-6) |
| `298c815` | Added `requirements.txt` (`trezor==0.20.2`, `python-bitcoinlib==0.12.2`), recorded `one.json` and `three.json` through `trezorlib.btc.sign_tx`, and added the first `adapter.py`, which imported `trezorlib.protobuf` and `trezorlib.messages` | OpenAI Codex (GPT-6) |
| `f06816b` | Removed both LGPL packages. Added the first `wire.py`, rewrote `adapter.py` (`table`, `Exchange`, `sign`, `check`) without `trezorlib`, and added `emulator.py` | OpenAI Codex (GPT-6) |
| `5a23600` | Rewrote `wire.py` and moved `adapter.table` into `wire.build_tx_table`, described as a clean-room rebuild in session `5aec8ddcf9d8e4b48d2addf2858c2267` | Antigravity (Gemini 3.1 Pro) |
| `b37b83c` | Added the field-number upper bound in `decode`, the `pre_sign` gate inside `adapter.sign`, and an interface-facts docstring on `emulator.py` (code otherwise unchanged) | Antigravity (Gemini 3.1 Pro) |
| `e27cca1` | `adapter.py` review fixes: `check` compares host packets byte for byte with `wire.packets`, `sign` refuses inputs from more than one funding transaction, `Exchange.answer` requires a bytes signature. Written without consulting `trezorlib` or firmware source | Claude Code (Claude Opus 5.5) |

`f06816b` replaced this repository's own `trezorlib` call sites from
`bccd673` and `298c815` (`btc.sign_tx`, `btc.from_json`,
`btc.get_public_node`, `btc.get_address`, `debuglink.load_device`,
`protobuf.load_message` and the `trezorlib._internal.emulator.CoreEmulator`
launcher) with code that produces the same bytes. Whether that session also
opened `trezorlib` source files is not recorded. The package was installed in
the environment that made the recordings.

## What is known about the `5a23600` rebuild

* **The brief is not available.** The behavioural specification given to
  session `5aec8ddcf9d8e4b48d2addf2858c2267` is not in this repository, in
  the PR #233 description, comments or review threads, or in any other
  branch, and the maintainer's records searched on 2026-12-16 do not hold it.
  Neither is the session transcript. Nobody can check what the implementer
  was shown.
* **`build_tx_table` follows the earlier `adapter.table` closely.** Compare
  `git show f06816b:aegis/payments/experiments/regtest/adapter.py` with
  `build_tx_table` in `wire.py`. Both use the same row keys and the same
  field order in every submessage, including the same explicitly encoded
  default-valued optional fields (`(11,0),(12,0),(13,1)` in the header,
  `(9,0)` in the previous-transaction metadata, `(6,0),(20,0)` on previous
  inputs, `(20,0)` on spending inputs). Both raise the same internal error
  text, `fixture funding` (`f06816b` `adapter.py:30`, and `build_tx_table`).
  A specification of public interface facts and recorded bytes would not
  contain that string. So either the brief included the earlier code, or the
  implementer saw it.
* **The framing and varint functions were rewritten.** They add stricter
  input checks and use a different structure. They keep the earlier function
  names and argument order (`fields(*pairs)`, `path(tag, indices)`,
  `decode(body, skip)`, `packets(kind, body)`, `receive(next_packet)`), so the
  implementer was given at least the earlier interface.
* **The rest of `adapter.py` was not rebuilt.** `Exchange`, `check` and
  `sign` keep their `f06816b` structure. Later changes only added checks:
  `b37b83c` made `sign` run `pre_sign` and `Decision.before_sign`, and
  `e27cca1` added the host-packet, single-funding-transaction and
  signature-type checks listed above.
* **`emulator.py` was not rebuilt either.** Its code is unchanged since
  `f06816b`; `b37b83c` added only a docstring.

The "zero exposure to prior codec code" claim was therefore inaccurate and has
been withdrawn. The commit message of `5a23600` still carries it and cannot be
changed. This file supersedes it.

## What the code depends on

Every value the code puts on the wire or accepts from it is a public
interface fact or a byte in the committed recordings. All protobuf
definitions below are from the public
[`common/protob`](https://github.com/trezor/trezor-firmware/tree/core/v2.10.0/common/protob)
files at `core/v2.10.0`.

* **Message IDs** (`messages.proto`): `Initialize=0`, `Success=2`,
  `Failure=3`, `GetPublicKey=11`, `PublicKey=12`, `LoadDevice=13`,
  `SignTx=15`, `Features=17`, `TxRequest=21`, `TxAck=22`,
  `ButtonRequest=26`, `ButtonAck=27`, `GetAddress=29`, `Address=30`,
  `DebugLinkDecision=100`.
* **Signing fields** (`messages-bitcoin.proto`): `SignTx` 1–5, 11–13;
  `TxRequest` 1–3, its `RequestType` values 0–3, details fields 1–2 and
  serialized fields 1–3. Replies use the legacy `TxAck` message: field 1 is
  a `TransactionType`, of which the code uses fields 1, 4, 6, 7, 9
  (metadata), 2 (`TxInputType` fields 1–6, 8, 20), 3 (`TxOutputBinType`
  fields 1–2) and 5 (`TxOutputType` fields 1–4). Enum values used:
  `InputScriptType` `SPENDADDRESS=0` and `SPENDWITNESS=3`;
  `OutputScriptType` `PAYTOADDRESS=0` and `PAYTOWITNESS=4`.
* **Emulator fields:** `GetPublicKey` 1, 4, 5, 6, `PublicKey` 2,
  `GetAddress` 1, 2, 5 and `Address` 1 (`messages-bitcoin.proto`);
  `Features` 2, 3, 4, 12, with 30 skipped, and `LoadDevice` 1, 6
  (`messages-management.proto`); `DebugLinkDecision` 1 with
  `DebugButton.YES=1` (`messages-debug.proto`). The launch flags,
  `TREZOR_*` environment variables and UDP ports 23941/23942 are the
  emulator binary's documented interface.
* **Recorded bytes:** `adapter.check` requires the `SignTx` header and every
  `TxAck` the table produces to equal, byte for byte, the host packets in
  `one.json` (14 requests), `fixture.json` (25) and `three.json` (38). So the
  table's output for these shapes is fixed by the recordings, not chosen by
  the code. That includes which optional default-valued fields are encoded.

What is not fixed by those facts is the Python itself: the names, control
flow and layout of `build_tx_table`, `adapter.py` and `emulator.py`. That part
follows the `f06816b` code described above.

## Maintainer determination

**Status:** Original determination made by @richardmentormatch on
2026-12-16 in
[#233](https://github.com/post-quantum-reserve/core/pull/233#issuecomment-7763933848)
(text below, unchanged). Amendment 1 made by @richardmentormatch on
2026-12-16 in
[#237](https://github.com/post-quantum-reserve/core/pull/237#issuecomment-7772974715).

### Original (signed)

> As maintainer, I determine that `wire.py`, `adapter.py` `Exchange` and
> `emulator.py` in `aegis/payments/experiments/regtest/` comply with
> Constitution §3.1. This is not a test-tooling exception and not a
> clean-room claim. The ground is that this code is not derived from
> copyleft work:
>
> 1. No `trezorlib` or `trezor-firmware` source text is copied. Nothing in
>    these files has been shown to come from either.
> 2. Every value the code encodes or accepts is a public interface fact: the
>    Trezor message IDs, protobuf field numbers and enum values listed in
>    `PROVENANCE.md`, from the published `core/v2.10.0` protobuf definitions,
>    the protobuf and HIDv1 wire formats, and the documented emulator launch
>    interface.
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
> Signed: @richardmentormatch, 2026-12-16

### Amendment 1 (signed)

Posted by @richardmentormatch on 2026-12-16 in
[#237](https://github.com/post-quantum-reserve/core/pull/237#issuecomment-7772974715),
copied word for word:

> As maintainer, I make Amendment 1 to the Constitution §3.1 determination for aegis/payments/experiments/regtest/, as written in PROVENANCE.md at b3e9f39:
>
> 1. Scope. The determination also covers adapter.table, adapter.sign, adapter.check and the rest of adapter.py's wire handling, not only Exchange.
> 2. This code talks to an external device over that device's published wire interface: its message IDs, field numbers, enum values, framing and launch flags. Speaking a published interface so that an external peer accepts the bytes is interoperability, not a pattern taken from a copyleft implementation's internals. The bytes themselves are fixed by the committed recordings. trezorlib's client state machine, protobuf reflection layer and message classes are not reproduced.
>
> Signed: @richardmentormatch, 2026-12-16

Any further amendment goes below with its own signature line.
`scripts/test_aegis_dependencies.py` fails while any signature line is still
pending.
