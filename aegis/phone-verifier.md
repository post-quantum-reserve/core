# Aegis phone verifier

[Continuon Aegis](README.md) · Draft product specification · v0.2 · 16 December 2026

**Direction.** Aegis is a phone app that checks a Bitcoin payment against the owner's own payee book and rules before the hardware wallet signs it. It works with the wallet and the signing device the owner already has. Coins stay on the owner's existing single-key addresses. Nothing moves to a vault, a multisig or a new script.

This document replaces the earlier plan in which an Aegis desktop app replaced Trezor Suite as the host for a Trezor. That desktop work now serves as the reference builder and test bed (§10). The [treasury continuity draft](README.md#archived-treasury-continuity-draft-v01) (v0.1, issue #199) stays on hold.

> **Status.** Specification only. No phone app, library release or checked proof for this phone-verifier specification exists. The earlier AArch64 amounts proof (#219/#221) is separate work. The checks in [verify.py](payments/experiments/regtest/verify.py) cover one regtest P2WPKH profile on one emulator build. Every claim below is a target, stated together with the conditions it depends on.

## 1. The problem

A person holds bitcoin on an ordinary single-key wallet, protected by a Trezor or a Ledger. Their computer builds each transaction and sends it to the device. The device screen shows the recipient address, the amount and the fee, and the person approves.

That screen check fails in practice in three ways.

1. **Address substitution.** Malware on the computer swaps the recipient for its own address. The device shows the attacker's address faithfully. People rarely compare all of a 42 to 62 character string against an independent source.
2. **Device-silent fields.** Some fields never reach the device screen or reach it in a form people cannot judge. An emulator study run for this plan in December 2026 (P01, 31 scripted malicious-host cases; its scripts and results are not yet in the repository) found six malicious-host cases on a Trezor T2T1 2.10.0 that the device accepted without any distinguishing prompt: change to an unusual internal index (0/7 or 1/999999), split change, replace-by-fee signalling, a relative timelock and transaction version 1. Twelve further cases, including every theft case, were caught only if the person compared carefully.
3. **No memory.** The device has no notion of "who I usually pay" or "how much is normal". Every payment is judged alone.

Aegis targets the person who keeps their existing addresses. It adds an independent second screen that knows their payees and rules, and it refuses on their behalf when the computer's transaction does not match.

## 2. Goals and non-goals

**Goals**

- G1. Stop a payment to an address the owner did not enroll, or above the owner's limits, before any signature exists, even when the computer is fully compromised.
- G2. Work with existing wallets (Sparrow, Electrum, Nunchuk, Bitcoin Core, Trezor Suite, Ledger Live) and existing signers (Trezor, Ledger, QR signers such as Keystone, Jade, SeedSigner, Passport and Coldcard Q), without moving coins.
- G3. Detect a tampering computer, tell the owner with evidence, and restrict further payments from it.
- G4. Put formal proof where it changes a decision: the small decision kernel that returns MATCH, HOLD or REJECT on the exact transaction bytes (§9).
- G5. Ship the checker as a library that other wallets can embed.

**Non-goals for this version**

- Moving coins into a vault, multisig, co-signer or timelocked script. These remain a later opt-in (§12).
- Watching the chain and broadcasting a pre-signed rescue transaction. Deferred (§12).
- Protecting against a compromised hardware wallet, a stolen seed or a person who approves a payment they were tricked into wanting (for example, an invoice from a scammer the person enrolled as a payee).
- Holding keys. The phone never holds a seed or a private key, and never signs a Bitcoin transaction.

## 3. Operating modes

The mode depends on how the owner's signer connects. Aegis picks the strongest mode the setup allows and tells the owner which one is in use.

| Mode | When it applies | What the phone does | What reaches the signer |
| --- | --- | --- | --- |
| **R · Relay** | QR signers (Keystone, Jade, SeedSigner, Passport, Coldcard Q). Later: a signer the phone drives directly over USB or Bluetooth (§3.4). | Scans the unsigned PSBT from the wallet and checks it. On MATCH and the owner's Confirm, shows a PSBT it rebuilds from the approved transaction (§3.1) as a QR for the signer. | Only the transaction the phone approved, in a PSBT the phone wrote. |
| **C · Compare** | USB signers driven by a desktop wallet that exports PSBTs (Sparrow, Electrum, Nunchuk desktop, Bitcoin Core with HWI). | Scans the unsigned PSBT, checks it and shows a summary. The owner approves on the device only if the device screen agrees with the phone. | Whatever the computer sends. The person's comparison binds what the device displays. |
| **G · Gate** | Wallets that do not export an unsigned PSBT: Trezor Suite, Ledger Live. | The owner turns off broadcasting in the wallet, signs, and gives the signed transaction to the phone. The phone checks it and broadcasts only on MATCH. | Whatever the computer sends. The check happens after signing, before broadcast. |

Mode C should normally be followed by a Gate step: the owner signs with broadcasting off in the wallet and the phone checks the signed transaction against the approved PSBT before broadcasting it. This binds the device-silent fields too, as long as the wallet really holds the transaction back.

### 3.1 Mode R · Relay

The phone is the only path from the wallet to the signer. The signer signs exactly the bytes the kernel matched, including every device-silent field. A compromised computer can only build a transaction the owner's rules accept, or nothing.

Flow:

1. The wallet shows the unsigned PSBT as an animated QR (BC-UR `crypto-psbt`, or BBQr for Coldcard Q).
2. The phone scans it, runs the checks in §5 and shows the summary (§6).
3. On MATCH the owner confirms the summary on the phone (or taps **Not what I intended**, which discards it). Only then does the phone reserve caps and change (§5.2, §5.3) and show a PSBT as a QR. The signer scans it, and the owner confirms on the signer.
4. The signer shows the signed PSBT. The phone scans it, checks it against the approved bytes (P5, §9) and broadcasts, or hands it back to the wallet.

The phone does not forward the wallet's PSBT. It builds a fresh, canonical PSBT version 0 from the kernel's approved unsigned transaction bytes, the verified funding evidence and the phone's own derivation data, and shows that. Each SegWit v0 or legacy input carries the verified previous transaction as `NON_WITNESS_UTXO` (in witness-stripped form, which has the same txid), since many signers require it for those inputs. SegWit and Taproot inputs also carry `WITNESS_UTXO`. P2SH-P2WPKH inputs will add the phone's own `REDEEM_SCRIPT` when that profile lands. The signer therefore never parses a container the computer wrote, which removes PSBT parser differences between the phone and the signer. The unsigned transaction inside is byte-identical to the one the kernel matched.

### 3.2 Mode C · Compare

The computer talks to the signer over USB, so the phone cannot stop it from sending other bytes. The protection is a two-screen check by the owner.

1. The wallet exports the unsigned PSBT as a QR or a file. Sparrow, Electrum and Nunchuk show PSBTs as QR codes. Bitcoin Core exports base64 text or a file. The phone accepts QR, file share and paste.
2. The phone checks the PSBT and shows the recipient as the payee's enrolled name plus the full address in groups of four, the amount, the fee and the change. The owner confirms or discards it on the phone before anything is reserved.
3. The owner starts signing in the wallet. The device shows recipient, amount and fee. The phone prompts the owner to compare the device screen with the phone, group by group. The owner approves only if they agree.
4. With broadcasting off, the phone runs the Gate check on the signed result (§3.3).

What this binds: the external recipient address, its amount and the fee, because the device displays them and the person compares them. What it leaves open: device-silent fields. A fully compromised computer can show the phone a clean PSBT and send the device a transaction that differs only in those fields, for example change to a far index such as 1/999999 that the device accepts without a distinguishing prompt. That signature then exists, and the computer can broadcast it without ever giving it to the phone. Step 4 catches this only if the signed transaction reaches the phone.

### 3.3 Mode G · Gate

Trezor Suite has a **Broadcast** switch in the send form options. With it off, Suite signs and offers to copy or download the signed transaction instead of sending it ([Suite send form docs](https://docs.trezor.io/trezor-suite/packages/suite/send.html)). Suite turns the switch off by itself when a locktime is set. As of December 2026 we have not confirmed a Suite feature that exports an unsigned PSBT for a standard send, and the same holds for Ledger Live's own send screen. Ledger's Wallet API offers `bitcoin.signPsbt` with a `broadcast` flag to Live Apps, which may allow a later Ledger Live integration ([Ledger developer docs](https://developers.ledger.com/docs/ledger-live/discover/integration/wallet-api/server/handlers/bitcoin)). Both need confirming on current releases before the app depends on them.

Flow:

1. The owner turns broadcasting off and signs as usual.
2. The wallet shows or saves the signed transaction. The phone scans or imports it.
3. The phone checks the signed transaction against the payee book and rules, verifies every input signature against its funding output, and broadcasts only on MATCH.

Limits, stated plainly to the user in the app:

- The wallet holds the signed transaction. A compromised wallet, or a tampered web page in Suite's browser version, can broadcast it anyway. The Gate only helps against a wallet that obeys its own switch.
- A signature that exists can leak later. After a REJECT the owner should treat the inputs as exposed to that transaction and spend them in a fresh, checked payment (§7).
- The web version is weaker than the installed app, because the page code can change between visits.

Aegis recommends Mode C (with Gate) or Mode R to Suite and Live users, and says why.

### 3.4 Phone-hosted signers (later)

A phone can be the device host itself: Android phones can drive a Trezor over USB OTG, and Bluetooth Ledger models connect to phones. In that case the phone sends the device exactly the approved bytes, which gives Relay-mode guarantees for USB and Bluetooth signers. The regtest harness's Trezor recordings show the message flow such a host must follow, but its codec ([wire.py](payments/experiments/regtest/wire.py)) stays test tooling: under its [provenance record](payments/experiments/regtest/README.md) (PR #237), product code must not import or copy it. A phone-hosted transport needs a fresh implementation with its own provenance record, its brief committed before implementation. This is a later phase (§11), behind the core QR modes. Each device family needs its own transport review and licence check against [deny.toml](../deny.toml).

## 4. Enrollment

Enrollment sets up the facts every later check relies on. It must not rely on the computer, because the computer is the thing Aegis distrusts.

### 4.1 Account

The phone needs the owner's account public key with its key origin: the master key fingerprint and the hardened account path, as in an output descriptor `wpkh([fingerprint/84'/0'/0']xpub…)` or a UR `crypto-account`. A bare xpub is not enough, because it records its parent's fingerprint, not the master's, and PSBT derivation entries are checked against the master fingerprint and full path (§5.1#6).

- **Preferred:** read it from the signer directly. QR signers show the account and its origin as a QR. For USB signers, read it from the wallet's export, then show receive address 0/0 on the device and compare it, and the derivation path where the device shows one, with the phone's own derivation. One matching address binds the account key. The path check catches a computer that exports a different account. Compare the master fingerprint too on devices that display it. Trezor Suite and Ledger Live cannot show change addresses on the device, so the change chain is not checked separately.
- **Network.** Each enrolled account, every payee and the chain source are bound to one network (mainnet, testnet, signet or regtest). Output scripts carry no network, so a payee address with another network's prefix is refused at enrollment, and the summary always names the network.
- The phone derives addresses itself. It never takes a wallet's "this is change" label as evidence.
- Supported script types, in order: P2WPKH (BIP84), P2TR key path (BIP86), P2SH-P2WPKH (BIP49), P2PKH (BIP44). The first release supports P2WPKH and P2TR. Other existing-address types follow (§11).

### 4.2 Payee book

A payee entry holds a name, one or more exact output scripts (shown as addresses), optional per-payee limits and the date and method of enrollment.

A payee address is enrolled only through a channel the computer does not control:

- scanning the payee's QR code with the phone camera (from the payee's own device, an invoice on paper, or a screen the owner trusts);
- typing it on the phone, followed by an out-of-band confirmation of the first and last eight characters with the payee;
- importing a signed address list from a payee who publishes one (later; needs a key-distribution story).

An address derived from the owner's own enrolled account cannot be enrolled as a payee. The payee book is never writable from the computer. A PSBT, a wallet label, a BIP 21 link opened on the computer or a clipboard value cannot add a payee. Every addition requires the phone's device unlock (biometric or PIN) and shows a **new payee** warning with a cooling-off delay the owner chooses (default 24 hours, can be waived per entry with an explicit second confirmation).

The payee book and rules are stored encrypted under a key held in the phone's hardware keystore (Android Keystore, StrongBox where present; iOS Secure Enclave), with user authentication required for every write. This stops another app or a copied backup from quietly adding a payee. It does not stop malware with full control of the phone (§8).

### 4.3 Rules

The owner sets rules once, on the phone, behind device unlock. Changes follow the same cooling-off rule as new payees, except tightening a rule, which applies at once.

## 5. Checks

All amounts are integer satoshis with checked arithmetic. The input is the exact PSBT bytes (BIP 174 version 0 or BIP 370 version 2) or, in Gate mode, the exact signed transaction bytes plus the approved PSBT when there is one. The checker never uses a wallet's summary in place of the bytes.

### 5.1 Structural checks

1. Parse the complete PSBT. Reject duplicate keys, duplicate input outpoints, trailing data, nonminimal lengths and inconsistent counts. Require at least one input and one output, every output value at least the dust threshold for its script type and at most 21,000,000 BTC (2,100,000,000,000,000 sats), and total outputs no greater than total inputs, which is itself within that limit. Reconstruct the unsigned transaction from the actual fields.
2. Establish every input's funding output (amount and script) from evidence the computer cannot forge. For every input and every script type: a present `NON_WITNESS_UTXO` must have a txid (double SHA-256 of its witness-stripped serialization, not of the full serialization) equal to the input's previous txid, and a present `WITNESS_UTXO` must equal, byte for byte, the output taken from `NON_WITNESS_UTXO` or from the phone's chain source, whichever is available. Any disagreement is REJECT, since signers may read either field.
   - **SegWit v0 and legacy inputs (P2WPKH, P2SH-P2WPKH, P2PKH).** A BIP 143 signature commits only to its own input's amount, so a computer that lies about other inputs' amounts across two signing rounds can collect signatures for a transaction with a hidden large fee. Require `NON_WITNESS_UTXO` for every such input, check that its txid, computed the same way, equals the input's previous txid, and take the amount and script from its output at the input's index. When `WITNESS_UTXO` is also present it must equal that output byte for byte. Without `NON_WITNESS_UTXO`, accept the amount and script only from the phone's own chain source (§5.5). Otherwise HOLD.
   - **Taproot inputs (P2TR).** A BIP 341 signature commits to every input's amount and script, so a false `WITNESS_UTXO` only produces an invalid signature. `WITNESS_UTXO` is enough only when every input of the transaction is Taproot. If any input is SegWit v0 or legacy, every input, Taproot ones included, needs hash-checked `NON_WITNESS_UTXO` or the phone's own chain source. Otherwise a computer could pair a valid v0 signature with a foreign input whose `WITNESS_UTXO` falsely claims an owner script, then replace that input's witness with its own.
3. Require every input to be the owner's: its script must equal one the phone derives from the enrolled account within the account's derivation bounds (§5.3), which include every used index. Inputs the owner does not own are outside this version: HOLD.
4. Classify every output as **payee** (exact script in the payee book), **change** (exact script of an unused internal address within the change window, §5.3), **self** (exact script of an unused external address within the receive gap limit) or **unknown**. A change or self script must also differ from every script the transaction spends. Self outputs send money back to the owner. They need no payee enrollment and count as no debit, but every other rule still applies. Self outputs are allowed only in a transaction with no payee output (a transfer to the owner's own wallet, such as the emergency spend in §7). In a payment, the only owner output allowed is change on the internal chain, so a payment that returns money to a receive address (such as change to 0/7) is REJECT.
5. Treat an absent `SIGHASH_TYPE` as `SIGHASH_ALL` (or `SIGHASH_DEFAULT` for Taproot), which is how signers treat it. Accept only those values. Any other sighash type is REJECT.
6. Cross-check signer metadata against the phone's own derivation, on inputs and outputs. Every `BIP32_DERIVATION` or `TAP_BIP32_DERIVATION` entry must name the key, fingerprint and path the phone derives for that exact script. Taproot entries must have empty leaf hashes (key-path only), and `TAP_INTERNAL_KEY` must equal the phone's internal key. A P2SH-P2WPKH `REDEEM_SCRIPT` must equal the phone's own. Only change and self outputs may carry output derivations. A payee or unknown output that claims an owner path is REJECT, because some signers hide outputs they believe are change.
7. Accept only the PSBT keys on the profile's allowlist and HOLD on any other key, whether unknown, proprietary or standard but outside the profile. The allowlist also bounds what the phone reads. In Relay mode the signer sees only the canonical PSBT the phone rebuilds (§3.1). For the first release:

   | Map | Allowed keys |
   | --- | --- |
   | Global | `UNSIGNED_TX` (v0), or `TX_VERSION`, `FALLBACK_LOCKTIME`, `INPUT_COUNT`, `OUTPUT_COUNT` (v2); `VERSION`; `TX_MODIFIABLE` only when zero |
   | Input, P2WPKH | `NON_WITNESS_UTXO`, `WITNESS_UTXO`, `SIGHASH_TYPE` (ALL), `BIP32_DERIVATION`; v2 adds `PREVIOUS_TXID`, `OUTPUT_INDEX`, `SEQUENCE` |
   | Input, P2TR key path | `WITNESS_UTXO`, `NON_WITNESS_UTXO`, `SIGHASH_TYPE` (DEFAULT or ALL), `TAP_BIP32_DERIVATION`, `TAP_INTERNAL_KEY`; v2 adds the same three |
   | Output | `BIP32_DERIVATION` or `TAP_BIP32_DERIVATION` and `TAP_INTERNAL_KEY` (change and self only); v2 adds `AMOUNT`, `SCRIPT` |

   Signatures, final scripts, `GLOBAL_XPUB`, `WITNESS_SCRIPT`, Tapscript fields (`TAP_KEY_SIG`, `TAP_SCRIPT_SIG`, `TAP_LEAF_SCRIPT`, `TAP_MERKLE_ROOT`, `TAP_TREE`), per-input required locktimes, MuSig2 and silent-payment fields are outside the list and HOLD. Later profiles (P2SH-P2WPKH, P2PKH) extend it explicitly.

### 5.2 Policy checks

| Rule | Default | Result when broken |
| --- | --- | --- |
| Every output is payee, change or self, as classified in §5.1 | On, cannot be turned off | REJECT, showing the unknown address |
| Payee in cooling-off period | 24 h | HOLD until it ends |
| Two separate kinds of cap, both checked. Per-payee caps (per payment and rolling 24 h and 30 days) bound only the amount paid to that payee, and only that amount is reserved against the payee. Wallet-wide caps (per payment and rolling 24 h and 30 days) bound the total debit, meaning verified inputs minus change and self outputs (all payee outputs plus fee), reserved once per transaction. | Owner sets; app proposes caps from history | REJECT above cap |
| Intended payment, when the owner entered an amount on the phone or scanned a BIP 21 request with the phone camera | Off unless entered | The transaction must have exactly one payee output, with exactly the intended amount. For a BIP 21 request its script must also equal the request's address, which must be enrolled. REJECT otherwise. Without an intended payment, an amount within caps is checked only by the owner reading the summary. |
| Fee | At most min(owner cap in sat/vB × nominal vsize, absolute cap). The vsize is the nominal key-path size for the enrolled descriptor, computed as ceil(weight / 4) under BIP 141 from the full serialization the signed transaction will have: the unsigned transaction, the segwit marker and flag, and for each input its witness with item count and length prefixes, holding a 64-byte Schnorr signature for BIP86, or a 71-byte low-R ECDSA signature (sighash byte included) and a 33-byte key for BIP84. It must never be computed from the largest possible witness, which would loosen the cap. An honest ECDSA signature is occasionally a byte or two shorter, so the true rate can exceed the cap by under 1%. §5.4 rechecks the fee against the same nominal size once it has verified that every witness is a canonical single-key witness. The owner's fee-rate cap is therefore a cap on this nominal rate, which every claim in this document about fee caps means. | REJECT above cap |
| Change goes to an unused internal address within the change window (§5.3) | Window = 20 | REJECT outside the window, including far indices such as 1/999999 |
| At most one change output | On | HOLD if more (split change) |
| Transaction version | 2 | HOLD otherwise |
| Absolute locktime | 0, or a block height with max(0, tip − 100) ≤ locktime ≤ tip (anti-fee-sniping). A locktime above tip is not final for the next block, so it would not relay. Timestamp locktimes (500,000,000 or more) are not accepted. If the locktime is above tip, the phone refreshes its tip once before deciding. | HOLD otherwise |
| Relative timelocks (BIP 68) in sequences | None, except a block-based lock no greater than the input's verified confirmations, which BIP 326 Taproot wallets set for anti-fee-sniping. Confirmations are counted against a tip synced within the last hour, refreshed once if the lock exceeds them. | REJECT for time-based locks or locks unmatured against a fresh tip; HOLD when the tip cannot be refreshed or the input's confirmation height is unknown |
| Replace-by-fee signalling | Owner choice, default allowed (most wallets signal it) | HOLD if the owner disallowed it |
| OP_RETURN and other non-standard outputs | None | REJECT |

Rolling-window caps count payments the phone has approved. In Mode R they are counted when the phone releases the PSBT to the signer, since the signer's result can be broadcast without coming back to the phone. In Mode C and in Mode G without broadcast by the phone, the phone cannot know whether an approved payment was broadcast. An approval is reserved only when the owner confirms the summary, never on a scan alone. The reservation of caps and change or self scripts is written to durable storage, and the write confirmed, before the phone shows the Relay QR or offers to broadcast, so a crash cannot lose it. Spent outpoints are not reserved: two transactions spending the same coin conflict on chain, so only one can confirm, and reserving coins would block fee bumps and the emergency spend in §7. Self-only transfers (no payee output) are exempt from the per-payment and rolling debit caps, because they move nothing out of the wallet. Their fee is still bounded by the fee cap. Approvals are counted once per unsigned txid, so scanning the same transaction again does not count it twice. In every mode an approval stays counted until its window expires, unless one of its inputs is spent by a different transaction with at least 6 confirmations. Seeing its inputs still unspent proves nothing, because the computer may be holding the signed transaction to broadcast later. This errs toward refusing.

### 5.3 Address windows

Two kinds of bound apply, and they differ on purpose.

- **Derivation bounds, for inputs.** On each chain, indices 0 to H + window, where H is the highest index the phone has seen used on that chain, or −1 if none is used yet. They include every used index, so any confirmed coin the owner holds can be spent.
- **Fresh-output windows, for change and self outputs.** Any unused index from 0 to H + window, so a chain with no history starts at index 0 and a gap left by out-of-order confirmations can be filled. "Unused" means absent from chain history, from the phone's own earlier approvals and from the transaction's own inputs. When the owner confirms a transaction, the phone reserves its change and self scripts against that unsigned txid, because its chain data can be up to 24 hours old (§5.5). A reservation counts as unused for the same txid, so a rescan or a later Gate check of the same transaction still matches. It is released when an input of that transaction is spent by a different transaction with at least 6 confirmations. Reusing a used address as change or self would let a computer pay "change" to an address the owner believes is spent from.

The window defaults to 20 on both chains (the receive gap limit and the change window). The owner may raise either, up to 1,000. They are bounded on purpose. A transaction that sends change to a valid but far-away index is a known way to hide funds from wallet recovery. Aegis treats a change output it cannot find within the window as an unknown output.

### 5.4 Signed-transaction checks (Gate and Relay return)

1. In Relay mode the signer returns a signed PSBT, a finalized PSBT or a raw signed transaction (some QR signers finalize on the device to shorten the QR). A finalized PSBT or raw transaction is checked exactly as returned. The phone builds the witness itself only from an unfinalized return with exactly one `PARTIAL_SIG` or `TAP_KEY_SIG` per input and no `FINAL_*` fields. Either way, the witness that will be broadcast is the one checked under steps 2 and 4.
2. With an approved PSBT: the witness-stripped signed transaction must equal the approved unsigned transaction byte for byte. When P2SH-P2WPKH and P2PKH land, the scriptSig must equal the one the phone builds for that input (redeem script, or signature and key) before the comparison, with those scriptSigs cleared.
3. Without one (Gate with Suite or Live): run every check in §5.1 and §5.2 on the signed transaction itself, using funding outputs from the phone's own chain source.
4. On every path, with or without an approved PSBT: every native SegWit input must have an empty scriptSig. Verify every input signature against its funding output (script and amount). Each witness must have the canonical item count for its type (two for P2WPKH, one for P2TR key path, no annex). Each ECDSA signature must be strict DER (BIP 66) with low S (BIP 146) and end in `SIGHASH_ALL` (0x01), and its key must be a 33-byte compressed key. Each Schnorr signature must verify (BIP 340) against the output key in the funding script. It must be 64 bytes (`SIGHASH_DEFAULT`) or 65 bytes ending in 0x01. Any other sighash flag is REJECT, since it would let a later party change outputs. Reject any invalid or missing witness.
5. Recheck the fee cap against the nominal vsize from §5.2. The fee itself is fixed by the inputs and outputs.

### 5.5 Chain state

The checks need chain state in every mode, not only in Gate mode: the used indices that anchor the gap limit and change window, the tip height for the locktime rule, funding outputs when no `NON_WITNESS_UTXO` is supplied, and confirmations for rolling caps. The phone gets it from a chain source the owner chooses (§13 Q4), never from the wallet on the computer. Funding outputs from the chain source come as full previous transactions whose hash the phone checks against the previous txid, never as bare amounts. Where the source is not the owner's own node, block headers and inclusion proofs are checked too. Without a current chain source the phone works offline from the last synced state, refuses any check that needs fresher data (HOLD), and says how old its data is. A nonzero locktime or a block-based relative lock is checked against a tip synced within the last hour. Other checks accept a sync up to 24 hours old. Older data gives HOLD.

### 5.6 Decision

| Result | Meaning | What the app does |
| --- | --- | --- |
| **MATCH** | Every check passes under the stated assumptions | Shows the summary. After the owner confirms: in Relay mode, shows the rebuilt PSBT for the signer; in Gate mode, offers to broadcast. |
| **HOLD** | No rule is broken, but evidence is missing or a soft rule needs the owner | Shows what is missing. Never approves. |
| **REJECT** | A rule is definitely broken | Shows the rule and evidence. Starts the mismatch response (§7) when the cause points to tampering. |

A crash, a timeout, an unreadable QR or an unsupported input is HOLD, never MATCH. A definite violation takes precedence over missing evidence.

## 6. The summary screen

The summary is what the owner compares with the hardware wallet screen, so it must be checkable at a glance and must never show a value it did not compute from the bytes.

- First line: the decision and, for REJECT or HOLD, the reason. The network, with anything other than mainnet highlighted.
- Each payee output: enrolled name, amount in BTC and sats, and the full address in groups of four characters, in the same grouping Trezor and Ledger use.
- Fee in sats and sat/vB, and the total leaving the wallet (debit).
- Change: amount and "returns to your wallet, internal address N".
- Self outputs: amount, "returns to your wallet, receive address N" and the full address in groups of four, so the owner can compare it with the device screen.
- Any unknown output, in red, with its full address.
- A details section with every input in order (txid:vout and verified amount).
- In Mode C, a comparison prompt that walks the owner through the device screens in order.
- **Confirm** and **Not what I intended** buttons. Nothing is reserved or released before Confirm. Not what I intended discards the transaction and asks whether to treat the computer as compromised.

An unknown amount is shown as unknown, never as zero. Two transactions that differ only in output order give different summaries.

## 7. Mismatch response

These REJECT findings point to a compromised or broken computer: an unknown output, change or self outside the window, a self output inside a payment (such as change to receive address 0/7), a time-based or unmatured relative timelock, owner derivation data on a payee or unknown output, a funding record that disagrees with its full previous transaction or the chain source, a disallowed sighash type, a payee amount that differs from an intended amount the owner entered, a signed transaction that differs from the approved one, and an invalid or non-canonical signature. A REJECT for an ordinary cap overrun does not. For tampering findings the app:

1. Refuses, says what differed and shows the expected and actual values.
2. Tells the owner not to approve anything on the hardware wallet for this payment, and to treat the computer as compromised.
3. Locks Compare and Gate payments for the enrolled account, because a wallet's own identifiers come from the computer and can be forged. Until the owner re-verifies the computer on the phone, payments need Relay mode (where the signer only sees what the phone rebuilds), or the owner may allow known payees only under a reduced cap. Self-only transfers stay allowed in every mode throughout, exempt from the debit caps and bounded only by the fee cap (§5.2), so the step 5 emergency spend always works.
4. Keeps a local record of the rejected bytes and the reason, which the owner can export as evidence.
5. If a signature already exists (Gate mode), advises the owner to spend the affected inputs promptly in a fresh, checked payment to one of their own addresses (a **self** output, §5.1), so the leaked transaction becomes invalid. Self payments need no payee enrollment, so the cooling-off delay does not apply.

## 8. Threat model and claims

### 8.1 Attackers considered

| Attacker | In scope? |
| --- | --- |
| Malware with full control of the computer, including the wallet app and the USB link | Yes. The main case. |
| A tampered wallet web page (Suite web) | Yes, with Gate's limits (§3.3). |
| Malware on the phone without root or system privileges | Partly. Hardware-keystore sealing (§4.2) and OS sandboxing apply. |
| Full compromise of the phone OS | No. It can change what the screen shows and what the app stores. Covered only when the computer is not also compromised. |
| Compromise of both phone and computer | No. |
| A compromised or counterfeit hardware wallet | No. |
| A payee the owner enrolled who turns out to be a scammer | No. Aegis checks the payment matches the owner's intent, not that the intent is wise. |
| Theft of the seed backup | No. |

### 8.2 Claims by mode, against a fully compromised computer

| Claim | Relay | Compare + Gate | Compare alone | Gate alone |
| --- | --- | --- | --- | --- |
| No signature exists for a payment to a non-enrolled external address the device displays | Yes | Yes, if the owner compares as prompted | Yes, if the owner compares as prompted | No |
| No signature exists for a displayed payee amount or fee above the caps (fee rate on the nominal size, §5.2) | Yes | Yes, if the owner compares | Yes, if the owner compares | No |
| No signature exists whose total debit exceeds the caps, including value sent to device-silent outputs such as far change | Yes | No | No | No |
| Device-silent fields (change index, timelocks, version, RBF) match the rules in the signed transaction | Yes | Only if the signed transaction reaches the phone before broadcast | No | Only if the signed transaction reaches the phone before broadcast |
| A bad signed transaction is never broadcast | Yes, if the phone or a trusted path broadcasts | No | No | No |
| Tampering is detected and reported | Yes | When the PSBT is bad or the signed transaction reaches the phone | When the PSBT itself is bad | When the signed transaction reaches the phone |

A fully compromised online computer can ignore the wallet's broadcast switch and broadcast a signature itself, so "reaches the phone" holds only when the computer's broadcast path is not compromised, for example when the computer is offline. "If the owner compares" is a real condition. The app makes the comparison short (name plus grouped address) and asks for it explicitly, but a person who taps through without looking gets the device's protection only.

### 8.3 Where the checker runs, and what the phone can and cannot isolate

- **Android.** The checker runs as native code inside the app sandbox. The payee book and rules are sealed under a Keystore key bound to user authentication (StrongBox where present). Android's Virtualization Framework (protected VMs) would isolate the checker from a compromised Android, but as of Android 16 and 17 its API is a system API: only apps signed with the platform key or preinstalled apps may create protected VMs, so a normal app cannot use it ([AVF API README](https://android.googlesource.com/platform/packages/modules/Virtualization/+/refs/heads/android17-release/libs/framework-virtualization)). Aegis will not claim pVM isolation unless that changes or a device maker ships the checker.
- **iOS.** No equivalent isolated environment is open to app developers. The checker runs in the app sandbox. The payee book is sealed under a Secure Enclave key with user presence required.
- **Both.** The normal OS draws the screen. A fully compromised phone can display MATCH for anything. This is why Aegis claims protection only while the phone and the computer are not both compromised.
- **Dedicated device.** If an owner wants the verifier isolated from a general-purpose OS, the same library can run on a small dedicated device with its own screen and camera. That is a later option, not part of this version.

### 8.4 What the proofs add, and what they do not

The kernel proof (§9) says: on every input, the pinned AArch64 kernel returns MATCH only for bytes that satisfy the frozen rules relative to the `Instruction` and `Evidence` it is given. It rules out a bug in the kernel's own transaction decoding or arithmetic turning an attacker's transaction into MATCH. It does not rule out a bug in the code outside the kernel that parses the PSBT, derives addresses or binds funding evidence: a wrong amount or script passed in would be judged correctly against the wrong facts. That code is checked at source level and by differential tests (§9), and the theorem states the decoded-input assumption ([verification.md §3 step 4](verification.md#3-active-payment-verification-plan)). It says nothing about the screen, the camera, the QR decoder, the person's comparison, the hardware wallet or the phone OS. Those are covered by testing and by the threat model above.

## 9. Verification

The proof obligations in [verification.md](verification.md) carry over with these placements.

| Contract | Where it applies in the phone verifier |
| --- | --- |
| P1 Payment integrity | Payee and change classification (§5.1, §5.2), generalised from one payee to every non-change output in the payee book |
| P2 Conservation | Fee and debit (§5.2) |
| P3 Authority | Payee book, rules and enrolled account as the authenticated instruction |
| P4 Presentation | The summary screen (§6), including network and ordered inputs, proved to round-trip through an independent reader |
| P5 Execution integrity | Relay release of a PSBT rebuilt from the approved bytes (§3.1) and the signed-transaction checks (§5.4) |

The binary proof stays limited to the decision kernel, as agreed in [verification.md §3](verification.md#3-active-payment-verification-plan). Phones run AArch64, so the pinned AArch64 kernel is the same code the app ships, not a stand-in. QR decoding, PSBT map parsing, BIP32 derivation, the screen and broadcasting stay outside the binary proof and are checked by source-level models, bounded checks and differential tests against Bitcoin Core.

The first proof profile stays P2WPKH. The app needs P2TR key-path spends early, because many current wallets default to it. The kernel profile is extended to P2TR before the app supports P2TR in Relay mode.

## 10. What carries over

| Existing work | Role now |
| --- | --- |
| [verify.py](payments/experiments/regtest/verify.py) `pre_sign` / `post_sign` | Reference behaviour for §5. Generalised from plain transactions to PSBT input, from one fixed profile to the rules in §5.2. |
| Regtest harness, Trezor emulator recordings, test codec | The reference builder and test bed. Produces PSBTs and signed transactions for the phone checker. The recordings guide phone-hosted Trezor signing (§3.4), but the codec stays test tooling and product code does not reuse it. |
| [PaymentGuaranteesSpec.lean](payments/PaymentGuaranteesSpec.lean) P1–P5 | Proof targets, placed as in §9. |
| Merged AArch64 amounts proof (#219/#221) and the ProofLib V2 measurement plan | Kernel proof track, unchanged. |
| P01 malicious-host cases | Acceptance tests, committed in phase 1 with an answer key written before the checker. Under the default settings, every case except two must end in REJECT or HOLD in Relay mode. The two exceptions MATCH by design, and the key records them: case 4 (a payment to an enrolled payee raised from 50,000 to 58,000 sats, inside every cap) is caught by the owner, because the phone summary shows the real amount, unless the owner entered an intended amount, which turns it into REJECT; case 21 (RBF signalled) is harmless, because fee bumping cannot redirect funds, and gives HOLD only if the owner has turned RBF off. |

The Aegis desktop app is now optional: a reference builder for people who want every step from building to broadcast checked, not the product's front door.

## 11. Work plan

| Phase | Deliverable | Exit criterion |
| --- | --- | --- |
| 0 | This specification reviewed under AGENTS.md §1.7 | Two counted passes; open questions in §13 answered or deferred by name |
| 1 | `aegis-check` library (Rust, `no_std` kernel plus a std reader for PSBT v0 and v2) and a command-line checker | All 31 P01 cases and the regtest recordings give the decision in the answer key; differential tests against Bitcoin Core `decodepsbt` and `analyzepsbt` agree on every field the checker reads |
| 2 | Android prototype: QR scan (BC-UR, BBQr), file and paste input, payee book, rules, summary, Relay and Compare + Gate on testnet and regtest | Sparrow + Trezor emulator and Sparrow + one QR signer run end to end; every P01 case gives the answer-key decision; a user trial with at least five people records whether they compare the device screen |
| 3 | Gate mode for Trezor Suite (installed and web) and a Ledger route | Confirm the current Suite and Live behaviour on real releases first; document exactly what each wallet holds back |
| 4 | iOS app | Same acceptance set as phase 2 |
| 5 | Kernel proof extended to P2TR and the policy table in §5.2 | Checked proof or a published obstruction, replayed independently |
| 6 | Phone-hosted signers (Trezor over USB OTG on Android, Bluetooth Ledger) | Transport and licence review per device family |

Phases 1 and 2 are the critical path. Phase 5 runs alongside them.

## 12. Later options, out of scope here

- **Chain watcher with rescue.** The phone or a server watches the owner's addresses and alerts on any spend the phone never approved. A pre-signed rescue transaction could race an attacker who holds the key. A race is not a guarantee, so this is an alert feature first.
- **Opt-in vault or co-signer.** For owners willing to move coins, a 2-of-2 with a policy co-signer, or a timelocked vault, turns the kernel's MATCH into a gate on a signature rather than on the owner's approval. That is the enforcement boundary verification.md §3 step 5 describes. It needs its own specification.
- **Other assets and networks.** Bitcoin only.

## 13. Open questions

1. Does the current Trezor Suite release export an unsigned PSBT for a standard send, and does the Broadcast switch exist in the web version? (Affects Mode G vs Mode C for Suite users.)
2. Does Ledger Live's own send flow allow signing without broadcast? Is a Live App using `bitcoin.signPsbt` with `broadcast: false` an acceptable route?
3. Which QR formats to support first: BC-UR `crypto-psbt` covers Sparrow, Keystone, Jade, SeedSigner, Passport and Nunchuk; BBQr covers Coldcard Q.
4. Chain source for the phone (needed in every mode, §5.5): the owner's own node, a chosen public Electrum server, or both. This is an integrity question as well as a privacy one: a public server can lie about history and confirmations unless headers and inclusion proofs are checked, and a short reorg can undo a conflicting spend.
5. Backup and phone replacement: how the sealed payee book and rules move to a new phone without letting a stolen backup add payees.
6. Library licence and the QR and PSBT dependencies, checked against [deny.toml](../deny.toml). `rust-bitcoin` and `secp256k1` are licensed CC0-1.0, which the allowlist does not include. Phase 1 needs a decision: amend the allowlist (a G1-locked change to `deny.toml` that needs maintainer approval) or keep a separately written PSBT, BIP32 and signature-check layer.
