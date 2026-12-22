# Brief: `aegis-trezor`, Codec v1 and the Bitcoin signing exchange

[Continuon Aegis](../README.md) · Implementation brief · 22 December 2026 · Requirements in [phone-verifier.md §3.4](../phone-verifier.md#34-trezor-connected-to-the-phone)

This brief is the only description of Trezor's interface that the implementer may use, together with the recorded packets named in §9 and the Aegis specification. It covers the Safe 3, Safe 5, Model T and Model One. The Safe 7's encrypted protocol gets its own brief.

**Rules for the implementer**

- Work in a fresh session that has not opened Trezor source code, `trezorlib`, a `.proto` file, `wire.py`, `adapter.py` or `emulator.py`.
- If a fact is missing here, stop and ask for the brief to be amended in its own commit. Do not look it up in someone else's code.
- Record the session, tool and model in [PROVENANCE.md](PROVENANCE.md).

Facts below are interface facts: numbers and formats a Trezor accepts or sends. Sentences marked **Policy** are Aegis's own decisions.

## 1. Shape of the crate

`crates/aegis-trezor`: `no_std` with `alloc`, no `unsafe`, no USB code, no clock and no randomness. It takes 64-byte packets in and gives 64-byte packets and events out, so the same code runs against an emulator, a recording or Android's USB API. It depends on `aegis-check` for transactions, addresses and the signed-transaction check, and on no protobuf, Trezor or Bitcoin crate.

## 2. USB

For the Android layer, not the crate. Vendor ID `0x1209`, product ID `0x53C1`. Use interface 0, which is vendor-specific (class `0xFF`), with one interrupt endpoint in each direction and 64-byte packets. Take endpoint addresses from the device's descriptors. Model One firmware before 1.7.0 used a HID interface instead. **Policy:** refuse it and ask the owner to update.

## 3. Packets (Codec v1)

A message has a 16-bit type and a protobuf body. Every packet is exactly 64 bytes, padded with zeros.

| Packet | Bytes |
| --- | --- |
| First | `3F 23 23`, type (2 bytes, big-endian), body length (4 bytes, big-endian), first 55 bytes of body |
| Following | `3F`, next 63 bytes of body |

**Policy, on receiving:** refuse a packet of another size, a wrong marker, and a body over 65,536 bytes. Ignore padding. Check the length before allocating. Any refusal ends the session.

## 4. Body encoding

Standard protobuf wire format. Only two wire types are used: 0 (varint) and 2 (length-delimited). A repeated integer field is written unpacked, one key per value. Booleans are varints 0 or 1.

**Policy, on writing:** fields in ascending number order. **Policy, on reading:** refuse truncated data, field number 0, varints over 64 bits or longer than needed, other wire types and a repeated non-repeated field. Skip well-formed fields this brief does not list, since newer firmware adds fields. Refuse message types it does not list.

## 5. Messages

| Type | Name | Direction | Fields used |
| --- | --- | --- | --- |
| 0 | Initialize | to device | none (starts a new session) |
| 2 | Success | from device | 1 text |
| 3 | Failure | from device | 1 code, 2 text |
| 11 | GetPublicKey | to device | 1 path (repeated), 4 coin, 5 input script type, 6 plain xpub prefix (bool) |
| 12 | PublicKey | from device | 1 node (nested), 2 xpub text, 3 master fingerprint |
| 15 | SignTx | to device | 1 output count, 2 input count, 3 coin, 4 version, 5 locktime |
| 17 | Features | from device | see §6 |
| 18 | PinMatrixRequest | from device | 1 kind (1 = current PIN) |
| 19 | PinMatrixAck | to device | 1 digits as text |
| 20 | Cancel | to device | none |
| 21 | TxRequest | from device | see §7 |
| 22 | TxAck | to device | see §7 |
| 26 | ButtonRequest | from device | 1 code, 2 pages, 4 screen name |
| 27 | ButtonAck | to device | none |
| 29 | GetAddress | to device | 1 path (repeated), 2 coin, 3 show on device (bool), 5 input script type |
| 30 | Address | from device | 1 address text |
| 41 | PassphraseRequest | from device | none |
| 42 | PassphraseAck | to device | 3 enter on device (bool) |
| 45 | RecoveryDevice | to device | 6 and 10, only as §8 sets them |

- **Nested node** (PublicKey field 1): 1 depth, 2 parent fingerprint, 3 child number, 4 chain code (32 bytes), 6 public key (33 bytes).
- **Coin names:** `Bitcoin`, `Testnet`, `Regtest`. Signet uses `Testnet`, whose addresses have the same form.
- **Input script types:** 3 = P2WPKH, 5 = P2TR key path. **Output script types:** 0 = an address, 4 = P2WPKH change, 6 = P2TR change.
- **Paths:** hardened steps have the top bit set (`0x80000000`).
- **Failure codes** worth telling apart: 4 cancelled by the owner, 6 PIN entry cancelled, 7 wrong PIN, 11 not set up, 15 busy. All others are a general failure. Text from the device is shown as plain text, with a length limit.

**Prompts.** In place of its answer the device may send ButtonRequest, PinMatrixRequest or PassphraseRequest. The host replies with the matching Ack and waits again.

- ButtonRequest: reply ButtonAck at once and tell the owner to look at the device. There is no answer until the owner acts.
- PinMatrixRequest (Model One only): the owner taps positions on a blank 3 × 3 grid. The grid is encoded like a numeric keypad: `7 8 9` on top, `4 5 6`, then `1 2 3`. **Policy:** accept only kind 1, never log the digits, and clear them after sending.
- PassphraseRequest: reply with field 3 true. **Policy:** never send a passphrase from the phone. If Features lacks capability 17 (passphrase entry on the device), cancel and explain.

## 6. Device identity and enrollment

Features fields: 2, 3, 4 firmware version (major, minor, patch); 5 bootloader mode; 8 passphrase enabled; 12 set up; 16 unlocked; 21 model; 30 capabilities (repeated); 44 internal model name. Fields 19, 27, 28 and 29 describe the backup (§8).

| Internal name | Model |
| --- | --- |
| `T1B1` | Model One (older firmware may send only field 21 = `1`) |
| `T2T1` | Model T (older firmware may send only field 21 = `T`) |
| `T2B1`, `T3B1` | Safe 3 |
| `T3T1` | Safe 5 |

**Policy:** refuse any other name, bootloader mode and a device that is not set up. P2TR spending needs firmware 1.10.4 on Model One and 2.4.3 on the others. The minimum version Aegis accepts for each model is set when that model is tested, and is never below those.

**Enrollment:** Initialize, GetPublicKey for the account path with field 6 true, then GetAddress for receive index 0 with field 3 true. **Policy:** rebuild the xpub from the nested node and require it to equal field 2. Require field 3, the master fingerprint. Require the returned address to equal the phone's own derivation before asking the owner to compare the screens. All three failures stop enrollment.

**Before signing:** send GetPublicKey again in the same session and require the same key and fingerprint as the enrolled account.

## 7. Signing

SignTx starts the exchange. The device then sends TxRequest messages and the host answers each with one TxAck, until the device sends request type 3. Nothing may be assumed about their order or number.

**TxRequest:** 1 request type; 2 details (nested: 1 index, 2 previous transaction ID); 3 results (nested: 1 signature index, 2 signature, 3 next piece of the signed transaction). Any TxRequest can carry results, so a signature can arrive long before the end.

**TxAck** has one field, 1, holding a nested body whose shape depends on the request:

| Request type | Details field 2 | Reply: fields inside TxAck field 1 |
| --- | --- | --- |
| 0 input | absent | 2 → input: 1 path (repeated), 2 previous txid, 3 previous index, 5 sequence, 6 input script type, 8 amount |
| 1 output, payee or self | absent | 5 → output: 1 address text, 3 amount, 4 = 0 |
| 1 output, change | absent | 5 → output: 2 path (repeated), 3 amount, 4 = 4 or 6 |
| 2 transaction data | present | 1 version, 4 locktime, 6 input count, 7 output count |
| 0 input | present | 2 → input: 2 previous txid, 3 previous index, 4 scriptSig, 5 sequence |
| 1 output | present | 3 → output: 1 amount, 2 script |
| 3 finished | | no reply; the exchange is over |

- **Transaction IDs** are 32 bytes in the usual displayed order, which is the reverse of their order inside a serialized transaction.
- **scriptSig** of a previous input is sent even when empty.
- Request types 4 to 7 exist for other coins, replacement transactions and payment requests. **Policy:** refuse them.
- When every input is P2TR the device does not ask for previous transactions.

**Policy, on answering**

1. The host holds one immutable plan: the approved transaction, its verified previous transactions, and the path of each input and of the change output. It is complete before SignTx is sent, and every reply is a function of the plan and the request only.
2. Refuse an index outside the plan, a previous transaction ID that is not one of the plan's, and a previous-transaction request type without details field 2.
3. Refuse the session after `16 + 8 × (inputs + outputs) + 4 × P` TxRequests, where `P` sums `1 + inputs + outputs` over the previous transaction of every input. Compute it with checked arithmetic.
4. Accept at most one signature per input. Limit the collected transaction to the unsigned size plus 2 bytes and 110 bytes per input.
5. At type 3, require one signature per input and a complete transaction. Then pass the transaction to `aegis_check::signed::check_signed` with the approved record. Release nothing else to the caller as a success.
6. If the session ends any other way after SignTx was sent, report **"a signature may exist"**, never "not signed".
7. Keep the exchange as an explicit state machine with a closed list of accepted messages, so that a future host-randomness step can be added as a new state. Do not guess its format now.

**Not enforced by the device alone:** the host must not rely on the Trezor to notice a wrong plan. The plan comes only from a MATCH and the owner's Confirm.

## 8. Backup check

The device can check a written backup against its own seed. The owner enters the words **on the Trezor**, and the device compares them. Safe 3, Safe 5 and Model T only.

**The dangerous neighbour.** The same message, type 45, also starts a normal recovery, which loads a seed into an empty device. Field 10 selects the operation: 0 = normal recovery, 1 = check only, 2 = unlock for making another backup. **If field 10 is missing, the device assumes 0.**

**Policy, on sending**

1. The crate has one function for type 45. It takes no arguments and always writes the same body: field 6 = 1 (accept only words from the standard list), then field 10 = 1, which is `30 01 50 01`. No public type, option or generic message sender can produce another body or the values 0 and 2.
2. Refuse Model One before sending anything. It makes the owner type the words on the host, in an order its screen gives.
3. No recovery word is ever typed on, sent to or sent by the phone. The message that asks the host for a word (type 46) is refused like any other unlisted type: send Cancel, end the session and tell the owner not to type words on the phone. Its reply (type 47) is never implemented.

**Before the check:** Initialize, then GetPublicKey, and require the enrolled key and fingerprint. This also makes a locked device ask for its PIN. Then Initialize again to read fresh Features, because the fields below are sent only while the device is unlocked.

| Features field | Meaning | **Policy** |
| --- | --- | --- |
| 12 set up | false: no seed | refuse |
| 16 unlocked | false: the other fields are missing | refuse |
| 19 backup state | 1: backup not made yet | refuse, tell the owner to make one |
| 27 backup unfinished | true: an earlier backup was interrupted | refuse, explain |
| 28 no backup | true: created without a backup | refuse, explain |
| 29 recovery state | 1: a recovery or check is already under way; 2: the device is unlocked for another backup | refuse, tell the owner to finish or cancel it on the device |

Refuse too if field 29 is missing. That last row matters: a device with an operation under way continues that one, whatever the new message says.

**The exchange:** send type 45. The device sends ButtonRequests, each answered with ButtonAck, and asks for its PIN and the words on its own screen. It then sends Success or Failure. **Policy:** no time limit, since entering words is slow, but refuse the session after 1,000 ButtonRequests.

| Answer | What the crate reports |
| --- | --- |
| Success | the device says the backup matches |
| Failure code 9 | the backup does not match, or the device could not check it; the owner should read the device's screen. The code does not tell these apart. |
| Failure code 4 | cancelled by the owner |
| Anything else, or a disconnect | no result; the check may still be open on the device |

Never report a match for anything but Success, and never interpret the message text. No signature can result from this exchange, so the "a signature may exist" rule in §7 does not apply.

**What a match does not show:** a passphrase is not part of the check, so an owner who uses one must keep it separately. The answer is the device's own claim, and a malicious device can lie.

## 9. Tests

- **Recordings.** `one.json`, `fixture.json` and `three.json` in [the regtest harness](../payments/experiments/regtest/README.md) hold real packets from a Model T emulator (firmware 2.10.0, one, two and three inputs, 14, 25 and 38 TxRequests). Decode every device packet, and require each host reply to carry the same meaning. The bytes may differ: the recordings also send optional fields at their default values.
- **Order.** Replay requests repeated and reordered. The replies must not change.
- **Hostile device.** Cover each refusal in §§3 to 8 with a test that fails when the check is removed: oversized lengths, endless requests, a foreign transaction ID, a changed key before signing, an altered signature or transaction, and a disconnect after the first signature.
- **Backup check.** Compare the sent body with the four bytes in §8, written by hand in the test. Cover every row of the Features table, a missing field 29, a request for a word, and each answer. On the emulators, run a matching backup, a wrong one and a cancelled one.
- **Emulators.** P2WPKH and P2TR payments with change, without change and to the owner's own receive address, on the emulator of every model listed. Emulators are GPL programs: run them as separate processes, and never link or commit them.

## Sources

Read on 22 December 2026 from `trezor/trezor-firmware` at `b13e272`: `common/protob/protocol.md`, `messages.proto`, `messages-common.proto`, `messages-management.proto`, `messages-bitcoin.proto`, `docs/common/bitcoin-signing.md`, `docs/common/message-workflows.md`, `docs/common/protocol_v1/passphrase.md`, both firmware changelogs, and the USB descriptor constants in `legacy/firmware/usb.c`. For §8, also `core/src/apps/management/recovery_device/__init__.py` and `homescreen.py`, parts of `core/src/apps/base.py`, and the recovery handler in `legacy/firmware/fsm_msg_common.h`. The transaction-ID order, the early signature and the request counts were read from this repository's own recordings.
