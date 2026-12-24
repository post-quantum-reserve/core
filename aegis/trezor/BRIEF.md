# Brief: `aegis-trezor`, Codec v1 and the Bitcoin signing exchange

[Continuon Aegis](../README.md) · Implementation brief · 22 December 2026 · Requirements in [phone-verifier.md §3.4](../phone-verifier.md#34-trezor-connected-to-the-phone)

This brief is the only description of Trezor's interface that the implementer may use, together with the recorded packets named in §9 and the Aegis specification. It covers the Safe 3, Safe 5, Model T and Model One. The Safe 7's encrypted protocol gets its own brief.

**Rules for the implementer**

- Work in a fresh session that has not opened Trezor source code, `trezorlib`, a `.proto` file, `wire.py`, `adapter.py`, `emulator.py` or anything in `crates/aegis-trezor-emulator`, whose author read parts of `trezorlib`.
- If a fact is missing here, stop and ask for the brief to be amended in its own commit. Do not look it up in someone else's code.
- Record the session, tool and model in [PROVENANCE.md](PROVENANCE.md).

Facts below are interface facts: numbers and formats a Trezor accepts or sends. Sentences marked **Policy** are Aegis's own decisions.

## 1. Shape of the crate

`crates/aegis-trezor`: `no_std` with `alloc`, no `unsafe`, no USB code, no clock and no randomness. It takes 64-byte packets in and gives 64-byte packets and events out, so the same code runs against an emulator, a recording or Android's USB API. It depends on `aegis-check` for transactions, addresses and the signed-transaction check, and on no protobuf, Trezor or Bitcoin crate.

## 2. USB

For the Android layer, not the crate. Vendor ID `0x1209`, product ID `0x53C1`. Use interface 0, which is vendor-specific (class `0xFF`), with one interrupt endpoint in each direction and 64-byte packets. Take endpoint addresses from the device's descriptors. Model One firmware before 1.7.0 used a HID interface instead. **Policy:** refuse it and ask the owner to update.

**Plugged in while locked.** The Safe 3, Safe 5 and Model T start their USB connection only after the owner has entered the PIN on the device. Until then the phone sees no USB device at all, so there is nothing to open and nothing to send to. The device shows its lock screen meanwhile. Once the PIN is right, it appears as a newly attached device, already unlocked. This happens each time it is plugged in. A device without a PIN appears shortly after it is plugged in. Model One appears at once, locked or not.

**Policy:**

- When the app looks for a Trezor and finds none, it says: "Connect your Trezor. If it is already connected, enter the PIN on the Trezor itself." It does not report a fault, and mentions the cable only as the next thing to try.
- It then waits for a device to be attached, with no time limit and a way for the owner to stop, and goes on by itself when one appears. The owner may take as long as they like over the PIN.
- Whenever the app asks the owner to unplug the Trezor and connect it again, it also says to enter the PIN on the Trezor.

**Locked while connected.** A device that locks itself later stays visible on USB, and is handled by its messages (§5).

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

**Zero and empty values.** Many protobuf encoders leave these out. This one must not. **Policy:** write every field this brief lists for the message being sent, even when its value is 0, false or empty. A zero-length value is its key and a zero length. For example, GetAddress always carries field 3, and a previous transaction always carries its locktime. The exceptions are the ones the tables state: which of an output's fields 1 and 2 is sent, and which shape TxAck takes.

**Missing fields, on reading.** A field that is not there is different from a field that is 0. **Policy:** end the session if a field in this table is missing, and treat every other missing field as unknown, never as a safe value.

| Message | Fields that must be present |
| --- | --- |
| PublicKey | 1 with all five node fields listed below, 2, 3 |
| Address | 1 |
| Features | see §6 |
| PinMatrixRequest | 1 |
| TxRequest | 1. Details field 1 for request types 0 and 1, and details field 2 for request type 2. In results, fields 1 and 2 come together or not at all; field 3 may come alone. |

A TxRequest of type 2 has no details field 1. One of type 3 has empty or missing details. A Failure without a code is a general failure.

## 5. Messages

| Type | Name | Direction | Fields used |
| --- | --- | --- | --- |
| 0 | Initialize | to device | none (starts a new session) |
| 2 | Success | from device | 1 text |
| 3 | Failure | from device | 1 code, 2 text |
| 11 | GetPublicKey | to device | 1 path (repeated), 4 coin, 5 input script type, 6 plain xpub prefix (bool) |
| 12 | PublicKey | from device | 1 node (nested), 2 xpub text, 3 master fingerprint |
| 15 | SignTx | to device | 1 output count, 2 input count, 3 coin, 4 version, 5 locktime, 15 show addresses in groups of four (bool) |
| 17 | Features | from device | see §6 |
| 18 | PinMatrixRequest | from device | 1 kind (1 = current PIN) |
| 19 | PinMatrixAck | to device | 1 digits as text |
| 20 | Cancel | to device | none |
| 21 | TxRequest | from device | see §7 |
| 22 | TxAck | to device | see §7 |
| 26 | ButtonRequest | from device | 1 code, 2 pages, 4 screen name |
| 27 | ButtonAck | to device | none |
| 29 | GetAddress | to device | 1 path (repeated), 2 coin, 3 show on device (bool), 5 input script type, 7 show in groups of four (bool) |
| 30 | Address | from device | 1 address text |
| 41 | PassphraseRequest | from device | none |
| 42 | PassphraseAck | to device | 3 enter on device (bool) |
| 45 | RecoveryDevice | to device | 6 and 10, only as §8 sets them |

- **Nested node** (PublicKey field 1): 1 depth, 2 parent fingerprint, 3 child number, 4 chain code (32 bytes), 6 public key (33 bytes).
- **Fingerprints** (PublicKey field 3 and node field 2) are integers. Written as 4 bytes, most significant byte first, the integer is the BIP 32 fingerprint, in the order that an xpub, a descriptor and a PSBT show it. Example, from BIP 32 test vector 1: the master fingerprint `3442193e` arrives as the integer 876,747,070, so PublicKey field 3 is `18 BE B2 88 A2 03`. Depth and child number are integers too, and the child number includes the hardened bit.
- **Integer sizes.** All integers are unsigned. Amounts have up to 64 bits, but the device never sends one. **Policy:** refuse a received integer over 32 bits in any field this brief lists, and a depth over 255.
- **Coin names:** `Bitcoin`, `Testnet`, `Regtest`. Signet uses `Testnet`, whose addresses have the same form.
- **Input script types:** 3 = P2WPKH, 5 = P2TR key path. **Output script types:** 0 = an address, 4 = P2WPKH change, 6 = P2TR change.
- **Paths:** hardened steps have the top bit set (`0x80000000`).
- **Failure codes** worth telling apart: 4 cancelled, usually by the owner, 6 PIN entry cancelled, 7 wrong PIN, 11 not set up, 15 busy, 19 busy with a wallet backup. All others are a general failure. Text from the device is shown as plain text, with a length limit.

**Prompts.** In place of its answer the device may send ButtonRequest, PinMatrixRequest or PassphraseRequest. The host replies with the matching Ack and waits again.

- ButtonRequest: reply ButtonAck at once and tell the owner to look at the device. There is no answer until the owner acts. Code 10 is an address to compare and code 20 is PIN entry. **Policy:** the app may choose its words by these two codes, and shows the general text for every other code or none.
- PinMatrixRequest (Model One only): the owner taps positions on a blank 3 × 3 grid. The grid is encoded like a numeric keypad: `7 8 9` on top, `4 5 6`, then `1 2 3`. **Policy:** accept only kind 1, never log the digits, and clear them after sending.
- PassphraseRequest: reply with field 3 true. **Policy:** never send a passphrase from the phone. If Features lacks capability 17 (passphrase entry on the device), cancel and explain.

**Prompt limits. Policy:** outside the backup check (§8), refuse the session after 200 ButtonRequests, 10 PinMatrixRequests or 10 PassphraseRequests in one exchange. An exchange runs from the host's request to its final answer. The recordings show 3 ButtonRequests per payment. These are checks against a device that never stops asking, not a time limit: the owner may take as long as they like.

**Address grouping. Policy:** always send GetAddress field 7 and SignTx field 15 as true, because the phone shows addresses in groups of four and the owner compares them by eye. The device leaves grouping off unless asked. Model One ignores both fields and shows addresses ungrouped, so the crate tells the app whether the model groups.

**Cancel and starting again.** After Cancel the device answers with a Failure, normally code 4. A reply may already be on its way when Cancel is sent.

- **Policy, after Cancel:** read and drop messages until a Failure arrives, at most 16, then end the session. The Android layer sets a time limit and closes the connection if nothing comes.
- **Policy, starting a session:** the previous session may have been cut off at any point. Send Initialize, which makes the device drop what it was doing. Until Features arrives, drop any other packets, including the rest of a half-read message, up to 2,048 packets. Outside these rules and the next one, unexpected messages are refused, never dropped.
- **When Initialize is answered with a Failure.** If the last session ended while the owner was entering words in a backup check (§8), the device answers the first Initialize with Failure code 4 only, and never sends Features for it. A second Initialize gets Features at once. A payment or address prompt left open does not cause this by itself: unless a check is open as well, one Initialize is enough there. Model One, which Aegis never asks for a backup check (§8), answers the first Initialize with Features at a payment, address, PIN or passphrase prompt. But a Failure can also be a late answer to the last session, and then Features still follows. The host cannot tell the two apart. **Policy:**
  - When a whole Failure message arrives before Features, with any code but 19 or with none, send Initialize once more and keep waiting. Do this once for each wait. Drop any later Failure like other packets, except code 19, so a device that never sends Features still runs into the time limit. A Failure whose body breaks the rules of §4 is dropped too, and does not cause a second Initialize.
  - From firmware 2.11.0, a Safe 3, Safe 5 or Model T that is making a wallet backup for another program answers every Initialize with Failure code 19, and Features never comes. Whenever code 19 arrives before Features, also after the second Initialize, end the session at once with that reason. The app tells the owner to finish what the Trezor shows and then try again. It does not suggest unplugging, which would interrupt the backup.
  - Features may arrive twice: after a second Initialize, or when the last session stopped between sending Initialize and reading the answer. So this holds at every session start, with or without a Failure: use the first Features. From then until any other message arrives, drop further Features messages, at most 4, whether or not a request has been sent in between. For example, if Features was read again after the shown address (§6, field 8), a further one that arrives before the owner has answered the comparison is dropped. If the last message was the Address reply, a Features there is refused. A fifth is refused, and so is any Features that was not asked for after another message has arrived. Sending Initialize again in the same session starts this rule afresh.
- **Locked while connected.** Every model answers Initialize at once, also while locked, with field 16 false. The one exception is the countdown after a wrong PIN: the device makes the owner wait before it checks the next PIN, and answers nothing meanwhile. The wait is 1 second after the first wrong PIN, then 3, 7, 15, 31 and so on. The next request that needs the seed, such as GetPublicKey, starts the PIN: the Safe 3, Safe 5 and Model T send ButtonRequest with code 20 and take the PIN on their own screen, and Model One sends PinMatrixRequest. After a wrong PIN, the Safe 3, Safe 5 and Model T ask again on the screen, perhaps with another ButtonRequest, and Model One sends Failure code 7. Once the PIN is right, the answer to the request follows. **Policy:** tell the owner to enter the PIN on the Trezor (on the phone's grid for Model One), and set no time limit.
- **When Features never comes.** This is about a device that is already attached (§2), so a missing PIN is not the reason. A countdown after a wrong PIN can be. Otherwise, if the last session stopped part-way through sending a message, the device can take the Initialize packet as the next piece of that message, because a first packet also has the form of a following one. It then keeps waiting. **Policy:** the Android layer sets a time limit on the wait for Features too. When it runs out, it closes the connection and first asks whether the Trezor shows a countdown. If so, the owner lets it finish and the app tries again. If not, it asks the owner to unplug the Trezor, connect it again and enter its PIN.
- A signature in a dropped message changes nothing: once SignTx was sent, the session has already been reported as "a signature may exist" (§7).

## 6. Device identity and enrollment

Features fields: 2, 3, 4 firmware version (major, minor, patch); 5 bootloader mode; 8 passphrase enabled; 12 set up; 16 unlocked; 21 model; 30 capabilities (repeated); 44 internal model name. Fields 19, 27, 28 and 29 describe the backup (§8).

**Policy, when a Features field is missing.** Older firmware omits newer fields, and the Safe 3, Safe 5 and Model T send field 8 only while unlocked.

| Field | If missing |
| --- | --- |
| 2, 3, 4 version | refuse |
| 5 bootloader mode | not in bootloader mode; normal firmware leaves it out |
| 8 passphrase enabled | unknown; read it again after unlocking, and never report "no passphrase" |
| 12 set up | refuse |
| 16 unlocked | treat as locked |
| 21 and 44 model | refuse if both are missing; if 44 is present it decides, and 21 is ignored |
| 30 capabilities | none |

| Internal name | Model |
| --- | --- |
| `T1B1` | Model One (older firmware may send only field 21 = `1`) |
| `T2T1` | Model T (older firmware may send only field 21 = `T`) |
| `T2B1`, `T3B1` | Safe 3 |
| `T3T1` | Safe 5 |

**Policy:** refuse any other name, bootloader mode and a device that is not set up. P2TR spending needs firmware 1.10.4 on Model One and 2.4.3 on the others. The minimum version Aegis accepts for each model is set when that model is tested, and is never below those. On the Safe 3, Safe 5 and Model T it is also never below 2.6.3, the first public release that can group addresses.

**Enrollment.** The Address reply to a shown address arrives only after the owner has acted on the device, so the phone's own check has to come first, in a separate request.

1. Initialize, then GetPublicKey for the account path with field 6 true. **Policy:** rebuild the xpub from the nested node and require it to equal field 2. Require field 3, the master fingerprint.
2. GetAddress for receive index 0 with field 3 **false**. The device answers without showing the address. **Policy:** require it to equal the phone's own derivation.
3. The crate reports "ready to compare", with the address the phone derived. The app shows that address, not the device's reply, and tells the owner to compare it with the Trezor's screen.
4. Only once the app says the address is on the phone's screen: the same GetAddress with field 3 **true**. The crate passes each ButtonRequest to the app as an event, and the app keeps the address on screen throughout.
5. **Policy:** require the second reply to equal the phone's derivation too. Then the app asks the owner whether the two screens matched. The device's reply alone does not count as that answer.

Any failure, or an owner who cancels or says no, stops enrollment and stores nothing.

Steps 2 to 5 are one operation that works for any receive index, so the app can also use it to check a later receive address. Enrollment uses index 0. Outside enrollment, a failure ends that check and leaves the enrolled account unchanged.

**An address on more than one page.** The Safe 3 has a small screen. From firmware 2.13.1 it shows a P2TR address on two pages. Up to 2.13.0 the address fits on one.

| Safe 3, addresses in groups of four | Firmware 2.13.2 | Firmware 2.6.3 (`T2B1`), 2.8.3 (`T3B1`) |
| --- | --- | --- |
| P2TR, 64 characters (`bcrt1p…`) | two pages: 44 characters, then 20 | one page |
| P2WPKH, 44 characters (`bcrt1q…`) | one page | one page |

These were seen on emulators with regtest addresses. A mainnet P2TR address is 62 characters: calculated from the screen's size, it also takes two pages, 44 characters and then 18, but nobody has seen that. That the change came with 2.13.1 was read from source and the public changelog, not observed.

- The break falls between two groups. A mark stands after the last group of the first page and before the first group of the second. Emulators report the mark as `...`; the screen draws a small symbol. It is not part of the address.
- The right button turns to the next page. On 2.13.2 the confirm button appears only on the last page. The device cannot tell whether the owner compared the pages.
- ButtonRequest is sent for the whole address, not for each page. On the Safe 3, its field 2 is the number of pages. The Safe 5 also counts its final confirmation screen, so an address on one page arrives there with 2. No message says which page is showing.

**Policy:** show the whole address on the phone, in groups of four, for as long as the Trezor shows it. Say: "Compare every group, to the end. If a small symbol follows the last group on the Trezor, there is another page: press its right button to see the rest." Say this for every Safe 3 and every address type. Never state where the break falls. On the Safe 3 only, if field 2 is over 1, the app may add the number of pages. It is only a hint: if it is missing, 0 or 1, the text stays the same. Ask the owner whether **the whole** address matched. The same firmware screen shows the payee's address during signing, so give the same advice there.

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
| 12 set up | true: has a seed; false: no seed | go on only for true |
| 16 unlocked | true: unlocked; false: the other fields are missing | go on only for true |
| 19 backup state | 0: no backup is due; 1: backup not made yet; 2: unlocked for another backup | go on only for 0; for 1, tell the owner to make a backup |
| 27 backup unfinished | false: no; true: an earlier backup was interrupted | go on only for false; otherwise explain |
| 28 no backup | false: no; true: created without a backup | go on only for false; otherwise explain |
| 29 recovery state | 0: nothing under way; 1: a recovery or check is already under way; 2: the device is unlocked for another backup | go on only for 0; otherwise tell the owner to finish or cancel it on the device |

Refuse if any field in this table is missing or has a value it does not list. The last row matters: a device with an operation under way continues that one, whatever the new message says.

**The exchange:** send type 45. The device sends ButtonRequests, each answered with ButtonAck, and asks for its PIN and the words on its own screen. It then sends Success or Failure. **Policy:** no time limit, since entering words is slow, but refuse the session after 1,000 ButtonRequests.

| Answer | What the crate reports |
| --- | --- |
| Success | the device says the backup matches |
| Failure code 9 | the backup does not match, or the device could not check it; the owner should read the device's screen. The code does not tell these apart. |
| Failure code 4 | cancelled; the check may still be open on the device. The owner's own cancel closes it, but the device sends the same code when something else interrupts the check, such as the device locking itself. |
| Anything else, or a disconnect | no result; the check may still be open on the device |

**A check left open.** If the phone sends Cancel while the owner is entering words, or goes silent, the check stays open on the device. Features field 29 then refuses a new check, by the table above. Payments still work meanwhile. Unplugging does not end the check. **Policy:** after a check that ended without Success or Failure code 9, tell the owner to look at the Trezor and to finish or cancel the check there if it is still open. Do not suggest unplugging for this.

Never report a match for anything but Success, and never interpret the message text. No signature can result from this exchange, so the "a signature may exist" rule in §7 does not apply.

**What a match does not show:** a passphrase is not part of the check, so an owner who uses one must keep it separately. The answer is the device's own claim, and a malicious device can lie.

## 9. Tests

- **Recordings.** `one.json`, `fixture.json` and `three.json` in [the regtest harness](../payments/experiments/regtest/README.md) hold real packets from a Model T emulator (firmware 2.10.0, one, two and three inputs, 14, 25 and 38 TxRequests). Decode every device packet, and require each host reply to carry the same meaning. The bytes may differ: the recordings also send optional fields at their default values.
- **Order.** Replay requests repeated and reordered. The replies must not change.
- **Hostile device.** Cover each refusal in §§3 to 8 with a test that fails when the check is removed: oversized lengths, endless requests, a foreign transaction ID, a changed key before signing, an altered signature or transaction, and a disconnect after the first signature.
- **Backup check.** Compare the sent body with the four bytes in §8, written by hand in the test. Cover every row of the Features table, each field missing, an unlisted value, a request for a word, and each answer. Failure code 4 must report that the check may still be open. On the emulators, run a matching backup, a wrong one and a cancelled one.
- **Encoding.** For every host message, compare the bytes with ones written by hand, including a zero locktime, a zero index, an empty scriptSig and a false flag. Test the fingerprint byte order with the example in §5.
- **Prompts and restarts.** Cover each prompt limit, a Cancel answered by a late reply and then a Failure, and a new session that starts after a half-sent message. For §5's rule on a Failure before Features, cover: a Failure and then Features only after the second Initialize; a Failure followed by two Features; two Features without a Failure; a Failure with code 19, which must end the session with no second Initialize; a Failure with another code and then one with code 19, which must end the session too; a Failure with a malformed body, which must be dropped with no second Initialize; a further Features while no request is outstanding, which must be dropped if no other message has arrived since the Features that was used, and a fifth, which must be refused; a device that answers every Initialize with a Failure, which must get no third one; and a Features that arrives after another message, which must be refused.
- **Enrollment.** Require that no shown-address request is sent before the silent one has matched and the app has reported the address on screen.
- **Locked Trezor.** Test the app's text and wait with no device attached, and with one that appears later. On a device, plug in a locked Safe 3, wait longer than the Features time limit, and then enter the PIN: the app must go on by itself. An emulator cannot show this, because it has no USB. Also lock a connected device and require the PIN prompt.
- **Two pages.** For a Safe 3, require the advice in §6 with ButtonRequest field 2 missing, 1 and 2. For a Safe 5 with field 2 = 2, require that no page count is shown.
- **Emulators.** P2WPKH and P2TR payments with change, without change and to the owner's own receive address, on the emulator of every model listed. Emulators are GPL programs: run them as separate processes, and never link or commit them.

### Driving an emulator

Test code only. None of the messages here may exist in the crate itself, not even behind a feature flag: they belong in a separate, unpublished test program.

**Transport.** An emulator listens on UDP on `127.0.0.1`, port 21324 unless changed. The debug channel is the next port up. One datagram carries one 64-byte packet, in the same Codec v1 format on both ports. To see whether it is up, send the 8 bytes `PINGPING`; it answers `PONGPONG`. The Safe 3, Safe 5 and Model T emulators open both ports only after the PIN is entered, so one started with a PIN set does not answer before that, and a test cannot enter that PIN through the debug channel.

**Starting one.** Each run uses a new empty directory, so the device starts without a seed.

| Emulator | How to start it |
| --- | --- |
| Safe 3, Safe 5, Model T | arguments `-O0 -X heapsize=20M -m main`; environment `TREZOR_PROFILE_DIR` (the directory), `TREZOR_UDP_IP`, `TREZOR_UDP_PORT`, and `SDL_VIDEODRIVER=dummy` for no window. The arguments are known to work for Model T 2.10.0 only. |
| Model One | run it from the empty directory, where it creates its storage file. The port is fixed at 21324. |

**Loading a seed.** On the normal port, send type 13 (LoadDevice) with field 1 = the words as one text. Optional: 3 PIN as text, 4 passphrase enabled (bool), 9 backup still needed (bool), 10 no backup (bool), 11 backup unfinished (bool). It asks for one confirmation and then sends Success. Use only published test words, such as SLIP-0014's `all` twelve times.

**Pressing buttons.** On the debug port, after sending ButtonAck on the normal port:

| Type | Name | Fields used |
| --- | --- | --- |
| 100 | DebugLinkDecision | one of: 1 button (0 no, 1 yes); 3 text to enter. It gets no reply. |
| 101 | DebugLinkGetState | 3 wait (0 answer now, 2 wait until a screen is up; not used by Model One) |
| 102 | DebugLinkState | 3 PIN grid (Model One); 13 screen content as pieces of text to join (the others) |

- Some screens may need more than one press. Decide by reading the screen content, not by counting.
- **PIN:** on the Safe 3, Safe 5 and Model T, send the PIN as text. On Model One, field 3 of the state lists the digits in keypad order: the answer for a digit is its position in that list, counted from 1.
- **Backup check:** the device asks, in this order, to confirm the check, for the number of words, to start entering, and for the words. The Safe 3 shows one extra screen before the number of words. Send the number of words as text, then each word as its own text; all words follow a single ButtonRequest. The result screen needs one more "yes" before Success or Failure arrives. Words with a bad checksum give a warning and start the entry again, so that case ends only with Cancel.

These emulator facts were read from source and from this repository's own harness. This brief's author has not run them. If one is wrong, stop and ask for a correction.

## Sources

Read on 22 December 2026 from `trezor/trezor-firmware` at `b13e272`: `common/protob/protocol.md`, `messages.proto`, `messages-common.proto`, `messages-management.proto`, `messages-bitcoin.proto`, `docs/common/bitcoin-signing.md`, `docs/common/message-workflows.md`, `docs/common/protocol_v1/passphrase.md`, both firmware changelogs, and the USB descriptor constants in `legacy/firmware/usb.c`. For §8, also `core/src/apps/management/recovery_device/__init__.py` and `homescreen.py`, parts of `core/src/apps/base.py`, and the recovery handler in `legacy/firmware/fsm_msg_common.h`. Added on 23 December 2026 for missing fields, grouping, Cancel and emulators: more of `base.py` and `fsm_msg_common.h`, `messages-debug.proto`, `docs/core/emulator/index.md`, `core/emu.py`, `core/src/apps/debug/`, `core/embed/io/usb/unix/usb.c`, `legacy/emulator/`, `legacy/firmware/fsm_msg_debug.h`, parts of `python/src/trezorlib/debuglink.py` and of the device tests' input flows, and this repository's `emulator.py`. For fingerprints, also `crypto/bip32.c`, the public-key handlers of both firmwares and `core/src/apps/common/keychain.py`. For a Trezor plugged in while locked, also `core/src/main.py`, `boot.py`, `session.py`, `workflow.py`, `core/src/apps/common/lock_manager.py` and `request_pin.py`, the USB start functions for devices and emulators, and `legacy/firmware/trezor.c` and `protect.c`, with `main.py` compared at firmware 2.6.3, 2.8.3 and 2.10.0. For addresses on two pages, also the Safe 3's address screen and text layout code, compared at 2.13.0 and 2.13.1. The Safe 5's page count comes from the review of #457, which read it at 2.7.2, 2.8.3 and 2.13.2. For the countdown, also `storage/storage.c`. For Initialize during a prompt on Model One, also `legacy/firmware/fsm.c`. For what Failure code 4 means, also `core/src/trezor/wire/message_handler.py` and, at firmware 2.6.3, `core/src/trezor/wire/__init__.py`. Failure code 19 during a backup comes from the review of #487, which read it at 2.11.0 and `b13e272`. The page table and the later lock were observed on Trezor's emulators by the author of #449, whose eight locked emulators also gave no answer before the PIN. Nobody has yet checked the plugged-in case on a real Trezor. That a backup check stays open, and that the next Initialize gets only a Failure, was also observed by the author of #449, on eight emulator builds of the Safe 3, Safe 5 and Model T (firmware 2.6.3 to 2.13.2), and not on a real Trezor. The transaction-ID order, the early signature and the request counts were read from this repository's own recordings.
