# Aegis phone verifier

[Continuon Aegis](README.md) · Draft product specification · v0.5 · 22 December 2026

**Direction.** Aegis is a phone app that checks a Bitcoin payment against the owner's own payee book and rules before the hardware wallet signs it. It works with the wallet and the signing device the owner already has. Coins stay on the owner's existing single-key addresses. Nothing moves to a vault, a multisig or a new script.

**Version 1 scope.** Version 1 is Relay mode (§3.1) only, with QR signers and with Trezor devices connected to an Android phone by USB (§3.4): the phone is the only path from the wallet to the signer and releases a transaction only after it passes the checks and, for a new payee or an amount over a cap, a 24-hour timed hold (§5.6). Compare and Gate (§3.2, §3.3) stay in this document as later, advisory extras that make no security claim against a malicious computer. The payment can come from a computer wallet or be created on the phone (§3.5), so a Trezor Suite user needs no second wallet. Trezor owners get Relay's protection only while the Trezor is used with the phone and not with a computer (§3.4). Ledger devices, Bluetooth and iPhone come later. Version 1 also shows safe receive addresses (§4.4), tests the owner's backup (§4.5), shows which coins sit behind an already public key (§4.6) and exports a shareable report of a refused payment (§7.1).

**Promises.** The [Aegis promises](promises.md) are the eleven sentences every rule here must keep. Where this document disagrees with one, the promise wins and this document is corrected.

This document replaces the earlier plan in which an Aegis desktop app replaced Trezor Suite as the host for a Trezor. That desktop work now serves as the reference builder and test bed (§10). The [treasury continuity draft](README.md#archived-treasury-continuity-draft-v01) (v0.1, issue #199) stays on hold.

> **Status.** Draft specification, partly built. The Rust checker and an Android debug app are on `main`; no app or library has been released. The decision rules are proved in a Lean model, and the shipped code is tested, not proved (§8.4). The earlier AArch64 amounts proof (#219/#221) is separate work. The checks in [verify.py](payments/experiments/regtest/verify.py) cover one regtest P2WPKH profile on one emulator build. Every claim below is a target, stated together with the conditions it depends on.

## 1. The problem

A person holds bitcoin on an ordinary single-key wallet, protected by a Trezor or a Ledger. Their computer builds each transaction and sends it to the device. The device screen shows the recipient address, the amount and the fee, and the person approves.

That screen check fails in practice in three ways.

1. **Address substitution.** Malware on the computer swaps the recipient for its own address. The device shows the attacker's address faithfully. People rarely compare all of a 42 to 62 character string against an independent source.
2. **Device-silent fields.** Some fields never reach the device screen or reach it in a form people cannot judge. An emulator study run for this plan in December 2026 (P01, 31 scripted malicious-host cases; its scripts and results are not yet in the repository) found six malicious-host cases on a Trezor T2T1 2.10.0 that the device accepted without any distinguishing prompt: change to an unusual internal index (0/7 or 1/999999), split change, replace-by-fee signalling, a relative timelock and transaction version 1. Twelve further cases, including every theft case, were caught only if the person compared carefully.
3. **No memory.** The device has no notion of "who I usually pay" or "how much is normal". Every payment is judged alone.

Aegis targets the person who keeps their existing addresses. It adds an independent second screen that knows their payees and rules, and it refuses on their behalf when the computer's transaction does not match.

## 2. Goals and non-goals

**Goals**

- G1. Stop a payment to an address the owner did not enroll before any signature exists, even when the computer is fully compromised. Hold a payment to a newly enrolled payee, or above the owner's limits, for 24 hours before any signature exists, so a deceived owner has time to notice and cancel.
- G2. Work with existing wallets and signers without moving coins. Version 1: wallets that export an unsigned PSBT by QR or file (Sparrow, Electrum, Nunchuk, Bitcoin Core) with QR signers (Keystone, Jade, SeedSigner, Passport, Coldcard Q) or a Trezor connected to the phone (§3.4), and payments created on the phone (§3.5). Later: Ledger with the phone as host, and the advisory modes for Trezor Suite and Ledger Live (§3.2, §3.3).
- G3. Detect a tampering computer, tell the owner with evidence, and restrict further payments from it.
- G4. Put formal proof where it changes a decision: the small decision kernel that returns MATCH, HOLD or REJECT on the exact transaction bytes (§9).
- G5. Ship the checker as a library that other wallets can embed.
- G6. Cover the rest of the owner's risk that a keyless phone can check: addresses for incoming coins, whether the written backup restores the account, and coins left behind an exposed key.

**Non-goals for this version**

- Moving coins into a vault, multisig, co-signer or timelocked script. These remain a later opt-in (§12). The optional move in §4.6 pays a fresh address of the same account, so the script type, keys and backup do not change.
- Watching the chain and broadcasting a pre-signed rescue transaction. Deferred (§12).
- Protecting against a compromised hardware wallet, a stolen seed or a person who approves a payment they were tricked into wanting (for example, an invoice from a scammer the person enrolled as a payee).
- Holding keys. The phone never holds a seed or a private key, and never signs a Bitcoin transaction.

## 3. Operating modes

The mode depends on how the owner's signer connects. Version 1 ships Relay only. Compare and Gate are later, advisory extras: they are described so the design stays coherent, but they make no security claim against a malicious computer (§8.2).

| Mode | When it applies | What the phone does | What reaches the signer |
| --- | --- | --- | --- |
| **R · Relay** (version 1) | QR signers (Keystone, Jade, SeedSigner, Passport, Coldcard Q), and Trezor devices the phone drives over USB (§3.4). Later: Ledger. | Scans the unsigned PSBT from the wallet, or creates one (§3.5), and checks it. On MATCH and the owner's Confirm, shows a PSBT it rebuilds from the approved transaction (§3.1) as a QR for the signer, or sends the same transaction to the Trezor. | Only the transaction the phone approved, in a form the phone wrote. |
| **C · Compare** (later, advisory) | USB signers driven by a desktop wallet that exports PSBTs (Sparrow, Electrum, Nunchuk desktop, Bitcoin Core with HWI). | Scans the unsigned PSBT, checks it and shows a summary. The owner approves on the device only if the device screen agrees with the phone. | Whatever the computer sends. The person's comparison binds what the device displays. |
| **G · Gate** (later, advisory) | Wallets that do not export an unsigned PSBT: Trezor Suite, Ledger Live. | The owner turns off broadcasting in the wallet, signs, and gives the signed transaction to the phone. The phone checks it and broadcasts only on MATCH. | Whatever the computer sends. The check happens after signing, before broadcast. |

In the later advisory modes, Mode C should normally be followed by a Gate step: the owner signs with broadcasting off in the wallet and the phone checks the signed transaction against the approved PSBT before broadcasting it. This catches bad device-silent fields only when the wallet really holds the transaction back, which a compromised computer need not do.

### 3.1 Mode R · Relay

The phone is the only path from the wallet to the signer. The signer signs exactly the bytes the kernel matched, including every device-silent field. A compromised computer can only build a transaction the owner's rules accept, or nothing.

Flow:

1. The wallet shows the unsigned PSBT as an animated QR (BC-UR `crypto-psbt`, or BBQr for Coldcard Q).
2. The phone scans it, runs the checks in §5 and shows the summary (§6).
3. On MATCH the owner confirms the summary on the phone (or taps **Not what I intended**, which discards it). Only then does the phone reserve caps and change (§5.2, §5.3) and show a PSBT as a QR. The signer scans it, and the owner confirms on the signer. On WAIT (a payee still in its cooling-off period, or an amount over a cap) the owner can confirm too, but the phone only reserves and starts the timed hold (§5.6). It shows the QR after the hold ends, when the owner opens the payment again, unlocks the phone and the checks pass again.
4. The signer shows the signed PSBT. The phone scans it, checks it against the approved bytes (P5, §9) and broadcasts, or hands it back to the wallet.

The phone does not forward the wallet's PSBT. It builds a fresh, canonical PSBT version 0 from the kernel's approved unsigned transaction bytes, the verified funding evidence and the phone's own derivation data, and shows that. Each SegWit v0 or legacy input carries the verified previous transaction as `NON_WITNESS_UTXO` (in witness-stripped form, which has the same txid), since many signers require it for those inputs. SegWit and Taproot inputs also carry `WITNESS_UTXO`. P2SH-P2WPKH inputs will add the phone's own `REDEEM_SCRIPT` when that profile lands. The signer therefore never parses a container the computer wrote, which narrows, but does not remove, the room for parser differences between the phone and the signer: the signer still parses the PSBT the phone wrote and the transaction inside it with its own code. The unsigned transaction inside is byte-identical to the one the kernel matched.

**What the timed hold protects, and what it does not.** The phone is the gate and holds the clock, so the hold protects an owner who is being deceived (a scam invoice, a fake support call, pressure to pay quickly): it gives a day, with reminders, to notice and cancel. It does not stop a determined owner, or anyone with the owner's signer, who can feed the signer a PSBT directly and skip the phone. A compromised phone is inside the trust boundary and can skip the hold. Moving the phone's clock forward does not shorten it, because release also needs the chain tip's median time past, from a fresh sync, to be past the release time (§5.6). Moving it back does not shorten it either, because every hold, cooling-off period, loosening delay and rolling limit must also run its full length on a third clock: the time since the phone started, sleep included, which nobody can set. The two dated clocks decide as before; this one can only make a wait longer. It starts from zero with the phone, so the app adds up what it has seen, keeps the count in the sealed ledger with the count at which each record was made, and saves it about once an hour while something waits, and with every other save. After a restart it counts the time since the start, or the difference to the last reading if that is smaller, so the count is never ahead of real time. Time while the phone is switched off, and up to about an hour before each restart (longer if Android holds the hourly save back or it fails), does not count, so a wait can take longer than a day and a payment can count for a limit longer than its period. Every time the phone shows for the end of a wait is therefore the earliest one: the later of the dated end and, while this clock has time left, that time from now on the phone clock. The median time past is not used for it, since it is as old as the last sync. A ledger from before this count has none: the count starts at zero when the app first opens it, however long the phone has been on, and its records wait their full length once more.

The dates themselves are guarded too, because the screens show them and because a date in the future would never end: set back to the time of an old sync, the clock would make that sync look new and date a new approval, payee or loosening in the past. So Confirm, enrollment and loosening a rule need a sync made in the last hour, measured by the time since the phone started, which nobody can set. An honest server's newest blocks then allow a clock at most two hours behind them, so a record can be dated about two hours early. Being offline or restarting the app therefore stops these actions until the next sync; cancelling a hold, removing a payee and tightening a rule need none. A server that withholds the newest blocks while the clock is set back agrees with that clock, so the phone cannot tell from the sync alone. It need not be the owner's usual one: someone deceiving the owner can have them enter another server and choose Start over, and without TLS anyone on the network path can withhold blocks. So the phone also keeps the latest time that any sync has proved to it: the median time past of the synced tip, or the phone clock at that sync if it is earlier, so that a server with blocks from the future cannot push it past the present by itself. The record is in the sealed ledger, survives Start over, a new server and another account, and only ever rises. No new approval, payee address or loosening may be dated before it. A reorganization that lowers the median time past does not stop a phone with a correct clock, since the later clock dates the record. A date can still be wrong: the same attack can date a record back to the last honest sync, and on a phone that has no such record, because Aegis was just installed or its data was erased, to any time after the built-in checkpoint. No wait or limit ends early by it, since the time since the phone started does not depend on the date (#631). If the phone clock was set far ahead during a sync with a server that also showed blocks from the future, the record stays ahead, and these actions stay refused until that time comes. A server cannot cause this alone, but over a connection without TLS someone on the network may also be able to move the clock, since phones do not authenticate the time they set themselves by. The refusal shows the recorded date and, after a warning about scams, the only way out: installing Aegis again, which erases its payees, limits, holds and records but no coins. A phone clock more than two hours ahead of the synced median time past is refused when Confirm would record a new approval (reconfirming an existing one dates nothing), at enrollment and when loosening a rule, so no approval or delay is dated more than two hours ahead of it. Since the phone cannot tell a fast clock from an old tip, the synced tip's median time past must be no more than two hours behind the phone clock (a phone clock behind it is accepted, and records are dated at it): a long block gap can keep refusing these actions until the next block, and a wrong phone clock must be corrected. Single-key coins cannot carry an on-chain delay, so no stronger hold exists without moving coins (§12).

### 3.2 Mode C · Compare (later, advisory)

Not in version 1. The computer talks to the signer over USB, so the phone cannot stop it from sending other bytes. The mode is an aid to a two-screen check by the owner. It makes no security claim against a malicious computer; it helps against a buggy or careless wallet and gives a careful owner a second, independent view.

1. The wallet exports the unsigned PSBT as a QR or a file. Sparrow, Electrum and Nunchuk show PSBTs as QR codes. Bitcoin Core exports base64 text or a file. The phone accepts QR, file share and paste.
2. The phone checks the PSBT and shows the recipient as the payee's enrolled name plus the full address in groups of four, the amount, the fee and the change. The owner confirms or discards it on the phone before anything is reserved.
3. The owner starts signing in the wallet. The device shows recipient, amount and fee. The phone prompts the owner to compare the device screen with the phone, group by group. The owner approves only if they agree.
4. With broadcasting off, the phone runs the Gate check on the signed result (§3.3).

What this binds: the external recipient address, its amount and the fee, because the device displays them and the person compares them. What it leaves open: device-silent fields. A fully compromised computer can show the phone a clean PSBT and send the device a transaction that differs only in those fields, for example change to a far index such as 1/999999 that the device accepts without a distinguishing prompt. That signature then exists, and the computer can broadcast it without ever giving it to the phone. Step 4 catches this only if the signed transaction reaches the phone.

### 3.3 Mode G · Gate (later, advisory)

Not in version 1, and no security claim against a malicious computer. Trezor Suite has a **Broadcast** switch in the send form options. With it off, Suite signs and offers to copy or download the signed transaction instead of sending it ([Suite send form docs](https://docs.trezor.io/trezor-suite/packages/suite/send.html)). Suite turns the switch off by itself when a locktime is set. As of December 2026 we have not confirmed a Suite feature that exports an unsigned PSBT for a standard send, and the same holds for Ledger Live's own send screen. Ledger's Wallet API offers `bitcoin.signPsbt` with a `broadcast` flag to Live Apps, which may allow a later Ledger Live integration ([Ledger developer docs](https://developers.ledger.com/docs/ledger-live/discover/integration/wallet-api/server/handlers/bitcoin)). Both need confirming on current releases before the app depends on them.

Flow:

1. The owner turns broadcasting off and signs as usual.
2. The wallet shows or saves the signed transaction. The phone scans or imports it.
3. The phone checks the signed transaction against the payee book and rules, verifies every input signature against its funding output, and broadcasts only on MATCH.

Limits, stated plainly to the user in the app:

- The wallet holds the signed transaction. A compromised wallet, or a tampered web page in Suite's browser version, can broadcast it anyway. The Gate only helps against a wallet that obeys its own switch.
- A signature that exists can leak later. After a REJECT the owner should treat the inputs as exposed to that transaction and spend them in a fresh, checked payment (§7).
- The web version is weaker than the installed app, because the page code can change between visits.

Version 1 does not serve Suite and Live users who sign over USB with the computer as host. A Suite user can instead connect the Trezor to the phone (§3.4) and create the payment there (§3.5). Ledger Live users can use a QR signer, or wait for Ledger support.

### 3.4 Trezor connected to the phone

In version 1 the phone can be the Trezor's host: the owner plugs the Trezor into an Android phone with a USB cable. The phone sends the device only the approved transaction, which gives Relay-mode guarantees without a QR signer. The library for this ([`aegis-trezor`](../crates/aegis-trezor/README.md)) is built and passes on Trezor's Safe 3, Safe 5 and Model T emulators ([what was tested](../crates/aegis-trezor/README.md)). It has not run against a Model One emulator or a real Trezor. The Android app enrolls an account from a Safe 3 and signs with it, tested with software devices only.

**Models.** All Trezor models can connect by USB. They differ in the protocol they speak.

| Models | Protocol over USB | Extra work |
| --- | --- | --- |
| Safe 3, Safe 5, Model T | Codec v1, unencrypted | None. PIN and passphrase are entered on the device. |
| Model One | Codec v1, unencrypted | The phone shows a blank PIN grid whose positions the device screen explains. The device shows addresses without grouping, so the phone must say so when it asks for a comparison. |
| Safe 7 | Trezor-Host Protocol, encrypted | Handshake, one-time code pairing and a pairing key kept in the phone's keystore. |

The phone refuses a model it does not know and firmware below the minimum set for that model. Bluetooth and iPhone are not in version 1.

**Enrollment.** The phone asks the Trezor for the account key and the master fingerprint. It asks for receive address 0/0 without showing it and checks it against its own derivation. It then shows its own address and asks the device to show the same one, and the owner must confirm that the two screens match. There is no way to skip this comparison.

**Signing.**

1. The checks, the owner's Confirm and any timed hold (§5.6) come first. Before that point the phone may read public keys but sends the device nothing about the payment.
2. The phone reads the account key and master fingerprint again and stops if either differs from the enrolled account. This catches a different device, seed or passphrase.
3. The phone records the approval as exposed in durable storage **before** it sends the first signing message, as it does before showing a QR. A Trezor can release a signature well before the last message: with two inputs, a Model T returned the first signature while still asking for data (issue #227). An unplugged cable or a cancelled session therefore never proves that no signature exists, and the reservations stay.
4. The device asks for parts of the transaction in an order it chooses. The phone answers every request from one immutable copy of the approved transaction, its verified previous transactions and the phone's own derivation paths. It copies no script, path or label from the wallet's PSBT. A repeated request gets the same bytes. A request outside that copy, an unknown message or too many requests ends the session.
5. The phone marks only its own **change** as change. It sends payee and **self** outputs as plain addresses, so the device shows them for the owner to confirm.
6. The returned transaction goes through every signed-transaction check in §5.4 before the phone broadcasts it or hands it back.

**What this does not cover.** A Trezor is not tied to one host. If the owner unlocks it for a computer, that computer can ask it to sign anything, and neither the phone nor the timed hold is involved. This is a larger gap than with a QR signer, because plugging into a computer is a Trezor owner's usual habit. The app must say so at setup and tell the owner to use the Trezor only with the phone.

**Seed leaks through signatures.** A malicious or faulty signer can leak its seed through the random-looking part of a signature, and the phone cannot detect that. Trezor has said that host-contributed randomness ("anti-exfil") is planned. The signing exchange must leave room for such a step, but version 1 makes no claim from it. Even when it exists, the specification may claim only what the scheme shows for the signatures it covers. It must not claim that a malicious device cannot leak its seed by any route.

**Passphrases** are entered on the device, never on the phone. Model One cannot take a passphrase on the device, so a Model One wallet that uses one is refused in version 1.

**Provenance.** The regtest harness's recordings show the message flow and serve as test vectors, but its codec ([wire.py](payments/experiments/regtest/wire.py)) stays test tooling: under its [provenance record](payments/experiments/regtest/PROVENANCE.md), product code must not import or copy it. The product codec is a fresh implementation written from a [committed brief](trezor/BRIEF.md), with its own [provenance record](trezor/PROVENANCE.md). Each later device family needs its own transport review and licence check against [deny.toml](../deny.toml).

### 3.5 Payments created on the phone

We have found no documented way to export an unsigned payment from Trezor Suite. So version 1 also lets the owner create a payment on the phone, with either kind of signer. The builder in step 2 exists as a library ([payment.rs](../crates/aegis-chain/src/payment.rs)); the app has the screens, including the broadcast step.

1. The owner picks an enrolled payee, or scans a BIP 21 request whose address is enrolled, and enters the amount. This is always an **intended payment** (§5.2): the transaction must pay exactly that payee exactly that amount, at the address the owner picked. If a payment still in force already pays that payee or that address that amount, the phone shows it first, with each address, each amount and the fee. It offers that payment's signing QR again only when it pays that address that amount and nobody else. The one other thing the phone builds, a move (§4.6), pays no payee, so it carries no intended payment. It must have exactly one output, a self output.
2. The builder selects coins, sets the fee and picks a fresh change address. It uses only confirmed coins whose previous transaction and inclusion proof the phone has verified (§5.5). When it spends from an address it spends every such coin on that address that is worth more than its own input costs at the chosen fee rate, so that none stays behind an exposed key (§4.6). It leaves such a coin behind only when a limit prevents spending it (the fee cap, the standard transaction size or the size a signer can receive), when an earlier payment still in force or another known transaction would spend it, or when it cannot be spent yet (it is unconfirmed, or a mining reward). The summary then shows the warning in §4.6. An address whose key is not public yet and where a coin would stay behind is used only when the others, each spent whole, cannot pay, and an address whose coin would cancel an earlier payment comes after those. It never picks an address the owner has given out for receiving (§4.4) as a destination.
3. The builder's output is an ordinary unsigned PSBT. It goes through the same checks, summary, Confirm, caps and timed hold as a PSBT scanned from a wallet. The checker gets no hint that the phone built it, and the builder cannot skip or relax a rule.
4. After signing and the §5.4 checks, the phone can broadcast the transaction through the owner's chain source. A server's reply is only a receipt. The payment counts as confirmed when a later sync proves it.

**Fees.** A fee estimate comes from the server, which can lie. The owner sees the rate and can change it, and the fee cap (§5.2) applies whatever the estimate says.

**What changes in the threat model.** The computer takes no part, so it cannot tamper with the payment. The phone both builds and checks, so the two-device independence of a scanned payment is gone. Against a compromised phone the only remaining check is the recipient and amount on the signer's screen, which the owner must still read. A compromised phone stays out of scope (§8.1).

## 4. Enrollment

Enrollment sets up the facts every later check relies on. It must not rely on the computer, because the computer is the thing Aegis distrusts.

### 4.1 Account

The phone needs the owner's account public key with its key origin: the master key fingerprint and the hardened account path, as in an output descriptor `wpkh([fingerprint/84'/0'/0']xpub…)` or a UR `crypto-account`. A bare xpub is not enough, because it records its parent's fingerprint, not the master's, and PSBT derivation entries are checked against the master fingerprint and full path (§5.1#6).

- **Preferred:** read it from the signer directly. QR signers show the account and its origin as a QR: a UR account export, a descriptor in one or two lines (plain or BBQr), or just the key with its origin, `[fingerprint/84'/0'/0']xpub…`. In that last form the first path step names the script type (84' for P2WPKH, 86' for P2TR). A Trezor connected to the phone returns the account key and master fingerprint over USB, and enrollment then **requires** the owner to compare one receive address on both screens (§3.4). For USB signers hosted by a computer (later modes), read it from the wallet's export, then show receive address 0/0 on the device and compare it, and the derivation path where the device shows one, with the phone's own derivation. One matching address binds the account key. The path check catches a computer that exports a different account. Compare the master fingerprint too on devices that display it. Trezor Suite and Ledger Live cannot show change addresses on the device, so the change chain is not checked separately.
- **Refused, the same way everywhere:** a description without its key origin; the receive or the change branch alone, because other wallets may use addresses the phone would not know; an unknown master fingerprint (`00000000`); a path other than purpose', coin type', account' for the script type and network; a key whose prefix names another script type (SLIP 132) or whose depth and child number are not those of the path; a wrong checksum. One reader (`aegis_qr::descriptor`) serves the app, QR codes and the command line. An account that the app already holds stays in use.
- **Network.** Each enrolled account, every payee and the chain source are bound to one network (mainnet, testnet, signet or regtest). Output scripts carry no network, so a payee address with another network's prefix is refused at enrollment, and the summary always names the network.
- The phone derives addresses itself. It never takes a wallet's "this is change" label as evidence.
- Supported script types, in order: P2WPKH (BIP84), P2TR key path (BIP86), P2SH-P2WPKH (BIP49), P2PKH (BIP44). The first release supports P2WPKH and P2TR. Other existing-address types follow (§11).

### 4.2 Payee book

A payee entry holds a name, one or more exact output scripts (shown as addresses), optional per-payee limits and the date and method of enrollment.

A payee address is enrolled only through a channel the computer does not control:

- scanning the payee's QR code with the phone camera (from the payee's own device, an invoice on paper, or a screen the owner trusts);
- typing it on the phone, followed by an out-of-band confirmation of the first and last eight characters with the payee;
- importing a signed address list from a payee who publishes one (later; needs a key-distribution story).

An address derived from the owner's own enrolled account cannot be enrolled as a payee. That covers every index on both chains from 0 to the highest used one plus 1,000, the widest window that can be set (§5.3), not only the window in force. The phone cannot recognise an own address further out than that. If one of a payee's addresses later comes within the derivation bounds, the phone checks and confirms no payment until the owner removes that payee. The payee book is never writable from the computer. A PSBT, a wallet label, a BIP 21 link opened on the computer or a clipboard value cannot add a payee. Every addition requires the phone's device unlock (biometric or PIN) and shows a **new payee** warning. Each new entry, and each address added to an existing entry, starts a cooling-off period of at least 24 hours. The owner may choose a longer one, never a shorter one, and there is no per-entry waiver. A payment to a payee in its cooling-off period gets the timed hold (§5.6): it is released no earlier than the end of that period, and enrolling a payee while a payment to it waits does not shorten the wait. So enrolling is never an instant way around the hold. Removing a payee takes effect at once and cancels any held payment to it. Its caps go with it: a payee added again has none until the owner sets them. What was approved to an address keeps counting towards the caps of any payee that has the address later (§5.2).

The payee book and rules are stored encrypted under a key held in the phone's hardware keystore (Android Keystore, StrongBox where present; iOS Secure Enclave), with user authentication required for every write. This stops another app or a copied backup from quietly adding a payee. It does not stop malware with full control of the phone (§8).

**Address types.** Enrollment accepts only the output types that §5.2 allows as standard: P2WPKH, P2WSH, P2TR, P2PKH and P2SH. It refuses every other type and says why. In particular, a `bc1z` (witness version 2) address is refused with a message that Bitcoin has not activated this type, so anyone could take coins sent there. This stays until a later version of this document adds the type after activation. An entry of a refused type that is already stored stays visible and is marked unusable. The payment rules keep rejecting such outputs whatever the payee book holds.

### 4.3 Rules

The owner sets rules once, on the phone, behind device unlock. Loosening a rule (raising a cap, turning RBF on, widening a window) takes effect only after the same 24-hour cooling-off as a new payee, with no waiver, so raising a cap is not a way around the hold on an over-cap payment. Loosenings take effect in the order of their dates, so one that has not yet run its day on the phone's running time (§3.1) holds back those dated after it. Tightening a rule applies at once, including to payments already waiting.

### 4.4 Receiving

The payment checks protect outgoing coins. A compromised computer can also show the owner the attacker's address as the owner's own receive address. The app therefore has a Receive screen.

1. The phone derives the lowest external address of the enrolled account that is unused (§5.3), is not reserved, has no known unconfirmed payment, has no public key on record (§4.6) and has not been given out before. It stays inside the receive window and within 20 addresses of the highest one with a confirmed payment, even if the owner has raised the window (§5.3), because other wallets commonly stop looking after 20 unused addresses.
2. It records the address as given out in durable storage before it shows it, then shows the network, the full address in groups of four and a QR code. If no address is left within that limit, it offers the oldest given-out address that has not been paid, and says so. It never widens the window by itself.
3. With a Trezor connected, the device shows the same address and the owner compares the two. With a QR signer, the app says how to show receive address N on the signer. Until the owner confirms the comparison, the screen says the address was not checked on the signer.
4. The screen says when chain data was last synced. With no completed sync, or one more than 24 hours old, it warns that the address may already have been used.

The payer must get the address from the phone screen or its QR code. If the owner copies it to the computer, or sends it through an account the computer controls, the computer can replace it on the way, and Aegis cannot see that. The screen says so.

In step 2, "not been paid" means that the phone knows of no payment, confirmed or not. An address reserved by an approval (§5.3) is skipped too. If no address is left even then, the screen shows none. It says that the server reports a payment to each one, or shows its key, and suggests another server and a new sync. A dishonest server can cause this by inventing an unconfirmed payment to every address or, if it knows the account's extended public key, a transaction that shows their keys (§4.6). So it can withhold an address, but only until a sync with an honest server: no payment or key it invents stays on the phone, and data it padded is downloaded again when it would push an honest server over the size limits. A server that hides real payments can influence which address is shown, including one that was already paid (§8.1). Neither can make the phone show an address that is not the owner's.

Giving out an address changes no rule in §5. It affects only which address the Receive screen and the payment builder (§3.5) pick next.

### 4.5 Backup check

The check answers one question: does the owner's written backup restore the enrolled account? It never needs the recovery words or the passphrase on the phone. **No Aegis screen accepts a recovery word**, and the app says that anyone asking for words on a phone is a scammer.

**On the owner's Trezor (Safe 3, Safe 5 and Model T).** Trezor firmware can compare a backup typed on the device with the seed it holds, without erasing anything.

1. The phone reads the account key and master fingerprint and stops if they differ from the enrolled account.
2. The phone starts the device's own backup check. The owner enters the words on the Trezor. Only the device's success reply counts as a match. The device uses one failure code both for a mismatch and for some checks it could not finish, so on failure the app points to the device's screen and does not say that the backup is wrong. The phone reads the device's state first and does not start the check when the device has no finished backup, or when a recovery or check is already under way, because the device would continue the earlier operation instead.
3. The device's check covers the words, not the passphrase, and the app says so. The phone therefore starts a new session and reads the account key and fingerprint again. A wallet with a passphrase makes the device ask for it, and the owner types it from the written copy. The backup check passes only when step 2 succeeded and this account equals the enrolled one.

The phone must be unable to send a request that wipes a device or starts a normal recovery. Model One is left out of version 1, because its recovery entry involves the host and needs its own review. The Safe 7 follows its own brief. The messages are in [trezor/BRIEF.md](trezor/BRIEF.md).

**On a spare signer (any supported signer).** The owner restores the backup on a second signer. The phone reads or scans its account and requires the same network class (mainnet or test network, which is all an account export can tell apart), script type, path, master fingerprint and account key. The app tells the owner never to erase their only working signer for this test. This is the stronger check, because it does not rely on the original device's word.

**Result.** The app records the date, the method and pass or fail of the last completed check for the enrolled account, keeps no history, and clears the record when another account is enrolled. Where the phone itself compared accounts, a failure says what differed. Every failure tells the owner to keep the working signer and not to erase it. An interrupted check is neither a pass nor a fail. If the cable comes out, the check may stay open on the Trezor, and the app tells the owner to finish or cancel it there.

**Recovery card.** The owner can save or print a card with the network, script type, account path, master fingerprint and first receive address. It holds no extended public key, recovery word or passphrase, and no public key beyond the one a P2TR address contains. After a restore, the owner compares it with what the signer and the phone show.

**Limits.** A pass shows that the backup restored this account on that day. It does not show that nobody else has a copy, that the seed was generated well, or, with the Trezor method, that the device reported honestly. With the spare-signer method the phone cannot tell which device showed the account: the original signer, or a computer wallet's export of the same account, would pass without any restore. The app says this next to a pass. The backup covers the coins, not the payee book or rules (§13 Q5).

### 4.6 Exposed keys

A P2WPKH address hides its public key behind a hash until the owner first spends from it. Coins that stay on, or later arrive at, such an address have lost that layer. Address reuse also gives a faulty signer more signatures under one key to leak from. A P2TR address carries its key from the start.

- **View.** For each account the app shows the coins on addresses whose key is already public and the coins on addresses whose key is not. It treats a key as public once the phone knows of any transaction, confirmed or not, that spends from the address. A key stays public even if the transaction is later replaced and the server stops listing it, so the phone also keeps the fact in durable storage. It stores it only on proof: a transaction that spends a known coin on the address and is either confirmed or carries a signature that verifies under the address's key. A key without such a signature is no proof, even in a confirmed transaction. Anyone who has the account's extended public key can write one, and neither a txid nor an inclusion proof covers a witness. Such a key counts as public only while the server shows it. If the phone stored it, one invented transaction could take every new address out of use for good. One line says that each address has a single way to spend, the account's key, because the phone derived it with no script path. A P2TR account gets a plain statement instead of a split.
- **Warning.** When a payment would leave a known coin on an address it spends from, the summary (§6) shows the amount left. A coin counts as gone only if a confirmed transaction spends it, or an unconfirmed one that conflicts with no other known transaction. After a fee bump that drops an input, that input's coin therefore still counts. Only direct conflicts are followed: if a payment that spends the replaced payment's change is cancelled with it, its other coins still count as gone, so the warning can miss them. Outputs of an unconfirmed payment that this payment replaces are not counted, because they disappear with it. This is information. It never changes the decision in §5.6.
- **Move.** For one P2WPKH address at a time whose key is already public, the owner can ask the phone to build a payment of all its coins worth spending to a fresh receive address of the same account, with the fee taken from the amount. If a limit in §3.5 prevents spending them all, it takes the largest that fit. It leaves coins that an earlier payment still in force would spend, unless the owner chooses to move them too. That stops the earlier payment only if the move confirms first, and the app says so. The summary's warning shows whatever stays, and another move can take it. The new address is the one the Receive screen would give out next (§4.4), never one the phone gave out before or has recorded as having a public key. If none is left, there is no move. It is a self transfer (§5.1), so it needs no payee or timed hold, and it goes through the same checks, summary, Confirm and signer as any payment. The app shows the fee and never starts a move by itself. It does not offer one whose fee would use up the coins.
- **What a move reveals.** A payment that empties one address into a single new one looks like an owner moving their own coins, so anyone reading the chain can guess that the new address has the same owner. The coins on the old address were already linked to each other. A move never adds coins from a second address, which would show that both have one owner. Moving several addresses close together in time, or later spending the new coins together, still suggests it. The phone does not know which addresses a computer wallet gave out. If the new address is one of them, the person who has it sees the moved coins, and a later payment to it puts both on one address. The app says all this before the owner starts a move.

**Limits.** The chain source can leave transactions out, so the app says "at least" for exposed coins. The view covers what the phone knows from the chain. It cannot know whether a computer wallet, a server or another person already holds the account's extended public key, which exposes every address in it. A key is visible again while a move waits to confirm. The app must not describe any of this as quantum-safe.

## 5. Checks

All amounts are integer satoshis with checked arithmetic. The input is the exact PSBT bytes (BIP 174 version 0 or BIP 370 version 2) or, in the later Gate mode, the exact signed transaction bytes plus the approved PSBT when there is one. The checker never uses a wallet's summary in place of the bytes.

### 5.1 Structural checks

1. Parse the complete PSBT. Reject duplicate keys, duplicate input outpoints, trailing data, nonminimal lengths and inconsistent counts. Require at least one input and one output, every output value at least the dust threshold for its script type and at most 21,000,000 BTC (2,100,000,000,000,000 sats), and total outputs no greater than total inputs, which is itself within that limit. Reconstruct the unsigned transaction from the actual fields.
2. Establish every input's funding output (amount and script) from evidence the computer cannot forge. For every input and every script type: a present `NON_WITNESS_UTXO` must have a txid (double SHA-256 of its witness-stripped serialization, not of the full serialization) equal to the input's previous txid, and a present `WITNESS_UTXO` must equal, byte for byte, the output taken from `NON_WITNESS_UTXO` or from the phone's chain source, whichever is available. Any disagreement is REJECT, since signers may read either field.
   - **SegWit v0 and legacy inputs (P2WPKH, P2SH-P2WPKH, P2PKH).** A BIP 143 signature commits only to its own input's amount, so a computer that lies about other inputs' amounts across two signing rounds can collect signatures for a transaction with a hidden large fee. Require `NON_WITNESS_UTXO` for every such input, check that its txid, computed the same way, equals the input's previous txid, and take the amount and script from its output at the input's index. When `WITNESS_UTXO` is also present it must equal that output byte for byte. Without `NON_WITNESS_UTXO`, accept the amount and script only from the phone's own chain source (§5.5). Otherwise HOLD.
   - **Taproot inputs (P2TR).** A BIP 341 signature commits to every input's amount and script, so a false `WITNESS_UTXO` only produces an invalid signature. `WITNESS_UTXO` is enough only when every input of the transaction is Taproot. The summary (§6) then says that the phone could not check the amount. If any input is SegWit v0 or legacy, every input, Taproot ones included, needs hash-checked `NON_WITNESS_UTXO` or the phone's own chain source. Otherwise a computer could pair a valid v0 signature with a foreign input whose `WITNESS_UTXO` falsely claims an owner script, then replace that input's witness with its own.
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

   Signatures, final scripts, any `GLOBAL_XPUB` the phone has not dropped, `WITNESS_SCRIPT`, Tapscript fields (`TAP_KEY_SIG`, `TAP_SCRIPT_SIG`, `TAP_LEAF_SCRIPT`, `TAP_MERKLE_ROOT`, `TAP_TREE`), per-input required locktimes, MuSig2 and silent-payment fields are outside the list and HOLD.

   Sparrow adds the account's own `GLOBAL_XPUB` to every PSBT it shows as a QR code (seen in 2.5.7). Before these checks run, the phone drops a `GLOBAL_XPUB` that repeats the enrolled account: the same key, chain code, depth, account number and network, and the same master fingerprint and path. The parent fingerprint and the `xpub`/`zpub` prefix may differ, because the phone uses neither. Such a record tells the phone nothing new. The phone takes no value from it, never passes it to the signer, and does not present it to the owner as something it checked. Any other `GLOBAL_XPUB` stays and is a HOLD, even beside the account's own.

   Later profiles (P2SH-P2WPKH, P2PKH) extend the list explicitly.

### 5.2 Policy checks

| Rule | Default | Result when broken |
| --- | --- | --- |
| Every output is payee, change or self, as classified in §5.1 | On, cannot be turned off | REJECT, showing the unknown address |
| Payee in cooling-off period (§4.2) | At least 24 h, no waiver | WAIT: timed hold until the period ends (§5.6) |
| Two separate kinds of cap, both checked. Per-payee caps (per payment and rolling 24 h and 30 days) bound only the amount paid to that payee, and only that amount is reserved against the payee. An earlier approval counts towards a payee's rolling caps if it paid one of the payee's addresses, under any name, or was made under the payee's name, to any address. Wallet-wide caps (per payment and rolling 24 h and 30 days) bound the total debit, meaning verified inputs minus change and self outputs (all payee outputs plus fee), reserved once per transaction. | Owner sets; app proposes caps from history | WAIT above a cap: timed hold of 24 h from the owner's Confirm (§5.6) |
| Intended payment, when the owner entered an amount on the phone or scanned a BIP 21 request with the phone camera | Off unless entered | The transaction must have exactly one payee output, with exactly the intended amount. For a BIP 21 request its script must also equal the request's address, which must be enrolled. REJECT otherwise. Without an intended payment, an amount within caps is checked only by the owner reading the summary. |
| Fee | At most min(owner cap in sat/vB × nominal vsize, absolute cap). The vsize is the nominal key-path size for the enrolled descriptor, computed as ceil(weight / 4) under BIP 141 from the full serialization the signed transaction will have: the unsigned transaction, the segwit marker and flag, and for each input its witness with item count and length prefixes, holding a 64-byte Schnorr signature for BIP86, or a 71-byte low-R ECDSA signature (sighash byte included) and a 33-byte key for BIP84. It must never be computed from the largest possible witness, which would loosen the cap. An honest ECDSA signature is occasionally a byte or two shorter, so the true rate can exceed the cap by under 1%. §5.4 rechecks the fee against the same nominal size once it has verified that every witness is a canonical single-key witness. The owner's fee-rate cap is therefore a cap on this nominal rate, which every claim in this document about fee caps means. | REJECT above cap |
| Change goes to an unused internal address within the change window (§5.3) | Window = 20 | REJECT outside the window, including far indices such as 1/999999 |
| At most one change output | On | HOLD if more (split change) |
| Transaction version | 2 | HOLD otherwise |
| Absolute locktime | 0, or a block height with max(0, tip − 100) ≤ locktime ≤ tip (anti-fee-sniping). This bound is Aegis policy, not a relay rule. A locktime above tip makes the transaction non-final for the next block unless every input sequence is 0xffffffff, in which case the locktime has no effect at all, so honest wallets have no reason to set one. Timestamp locktimes (500,000,000 or more) are not accepted. If the locktime is above tip, the phone refreshes its tip once before deciding. | HOLD otherwise |
| Relative timelocks (BIP 68) in sequences | None, except a block-based lock no greater than the input's verified confirmations, which BIP 326 Taproot wallets set for anti-fee-sniping. Confirmations are counted against a tip synced within the last hour, refreshed once if the lock exceeds them. | REJECT for time-based locks or locks unmatured against a fresh tip; HOLD when the tip cannot be refreshed or the input's confirmation height is unknown |
| Replace-by-fee signalling | Owner choice, default allowed (most wallets signal it) | HOLD if the owner disallowed it |
| OP_RETURN and other non-standard outputs | None | REJECT |

Rolling-window caps count payments the phone has approved. In Mode R they count from the owner's Confirm, including a payment still in its timed hold, since once released the signer's result can be broadcast without coming back to the phone. Cancelling a held payment releases its reservation. In the later Modes C and G without broadcast by the phone, the phone cannot know whether an approved payment was broadcast. An approval is reserved only when the owner confirms the summary, never on a scan alone. The reservation of caps and change or self scripts is written to durable storage, and the write confirmed, before the phone starts a timed hold, shows the Relay QR or offers to broadcast, so a crash cannot lose it. Spent outpoints are not reserved: two transactions spending the same coin conflict on chain, so only one can confirm, and reserving coins would block fee bumps and the emergency spend in §7. Self-only transfers (no payee output) are exempt from the per-payment and rolling debit caps, because they move nothing out of the wallet. Their fee is still bounded by the fee cap. Approvals are counted once per unsigned txid, so scanning the same transaction again does not count it twice. In every mode an approval stays counted until its window expires, unless one of its inputs is spent by a different transaction with at least 6 confirmations. Seeing its inputs still unspent proves nothing, because the computer may be holding the signed transaction to broadcast later. This errs toward refusing.

### 5.3 Address windows

Two kinds of bound apply, and they differ on purpose.

- **Derivation bounds, for inputs.** On each chain, indices 0 to H + window, where H is the highest index the phone has seen used on that chain, or −1 if none is used yet. They include every used index, so any confirmed coin the owner holds can be spent.
- **Fresh-output windows, for change and self outputs.** Any unused index from 0 to H + window, so a chain with no history starts at index 0 and a gap left by out-of-order confirmations can be filled. "Unused" means absent from chain history and from the transaction's own inputs and, for a self output, from the phone's other approvals. Change may return to an address that another approval already uses, as long as the phone's last sync shows no payment to it: a wallet keeps offering the same change address until a payment to it is broadcast, so a payment made during a timed hold, or a fee bump, often has it. Both change outputs stay the owner's. The cost is privacy: whoever controls the wallet can link two payments and put two coins on one key, which the phone then treats like any reused address (§4.6). If the other payment reaches the chain while this one is still in its timed hold, the address is used and the release is REJECT, so the owner cancels it and makes the payment again. That REJECT, also when a released payment is shown or scanned again, says that another approved payment used the change address, and starts no mismatch response (§7): both payments were approved on this phone. Once the other approval is older than 30 days, the phone no longer has its record, and the refusal is treated as any other unknown output. An approved payment that is itself on chain also uses its own change address. Scanned or shown again before it is settled, it is HOLD with a note that it is already on chain, not REJECT. If it is still in its timed hold, the note says that it was signed without this phone. When the owner confirms a transaction, the phone reserves its change and self scripts against that unsigned txid. A self script stays reserved because chain data can be up to 24 hours old (§5.5); a change script is recorded so that the phone can tell such a shared address from a wrong one. A reservation counts as unused for the same txid, so a rescan or a later Gate check of the same transaction still matches. It is released when an input of that transaction is spent by a different transaction with at least 6 confirmations. Reusing a used address as change or self would let a computer pay "change" to an address the owner believes is spent from.

The window defaults to 20 on both chains (the receive gap limit and the change window). The owner may raise either, up to 1,000. They are bounded on purpose. A transaction that sends change to a valid but far-away index is a known way to hide funds from wallet recovery. Aegis treats a change output it cannot find within the window as an unknown output.

### 5.4 Signed-transaction checks (Relay return, later Gate)

1. In Relay mode the signer returns a signed PSBT, a finalized PSBT or a raw signed transaction (some QR signers finalize on the device to shorten the QR). A finalized PSBT or raw transaction is checked exactly as returned. The phone builds the witness itself only from an unfinalized return with exactly one `PARTIAL_SIG` or `TAP_KEY_SIG` per input and no `FINAL_*` fields. Either way, the witness that will be broadcast is the one checked under steps 2 and 4.
2. With an approved PSBT: the witness-stripped signed transaction must equal the approved unsigned transaction byte for byte. When P2SH-P2WPKH and P2PKH land, the scriptSig must equal the one the phone builds for that input (redeem script, or signature and key) before the comparison, with those scriptSigs cleared.
3. Without one (the later Gate mode with Suite or Live): run every check in §5.1 and §5.2 on the signed transaction itself, using funding outputs from the phone's own chain source.
4. On every path, with or without an approved PSBT: every native SegWit input must have an empty scriptSig. Verify every input signature against its funding output (script and amount). Each witness must have the canonical item count for its type (two for P2WPKH, one for P2TR key path, no annex). Each ECDSA signature must be strict DER (BIP 66) with low S (BIP 146) and end in `SIGHASH_ALL` (0x01), and its key must be a 33-byte compressed key. Each Schnorr signature must verify (BIP 340) against the output key in the funding script. It must be 64 bytes (`SIGHASH_DEFAULT`) or 65 bytes ending in 0x01. Any other sighash flag is REJECT, since it would let a later party change outputs. Reject any invalid or missing witness.
5. Recheck the fee cap against the nominal vsize from §5.2. The fee itself is fixed by the inputs and outputs.
6. Compare the nonce point of every signature (`r` in ECDSA, `R` in BIP 340) with the others in the transaction and with every earlier signature of the account that the phone knows. Compare only signatures that verify under the account's own keys, so that a chain server cannot cause a false alarm with an invented one. The same value in two signatures over different messages or under different keys can reveal the private key: keys of one account differ by amounts that anyone with the extended public key can compute. A repeat is REJECT. It points to the signer, not the computer, so it does not start the mismatch response (§7). The phone withholds the transaction, tells the owner to stop using that signer, and explains that the coins need a new seed on a different signer. The same nonce point under the same key and over the same signed message is a rescan, not a repeat, even when the txid differs: no signature covers a `scriptSig`, so a chain server can return a copy of a payment with an invented one and a new txid. This finds only exact repeats. It does not find biased or deliberately chosen nonces (§8.1).

   Earlier signatures come from two places. The phone keeps the nonce and the signed message's digest of every signature that passed this check, so it finds a repeat between two payments made in one sitting, and no server can hide one. It keeps them for good, also after another account is enrolled. It saves them before it passes the payment on: if it cannot, the result is HOLD, and the owner can have the same signer's result checked again once the phone can save. The rest come from the synced history; the phone syncs before this check when its data is over ten minutes old, and if that fails or the owner skips it, the result says that the history is out of date. No proof covers a signature, so a server can alter one or leave a transaction out. So a MATCH states how many earlier signatures were compared, how many spends of the account's coins could not be (their signature does not verify, or a P2TR transaction also spends coins whose outputs the phone does not know), and that the server can leave payments out. Without a synced history it states that only the payments this phone checked were compared. Neither changes the decision. An unconfirmed transaction is the server's word alone, so its signatures are never counted as compared. They are checked only when they claim a nonce of this payment, and at most 16 of them beyond the number of the payment's own nonces, so that a server cannot stall the check.

### 5.5 Chain state

The checks need chain state in every mode, not only in Gate mode: the used indices that anchor the gap limit and change window, the tip height for the locktime rule, funding outputs when no `NON_WITNESS_UTXO` is supplied, and confirmations for rolling caps. The phone gets it from a chain source the owner chooses (§13 Q4), never from the wallet on the computer. Funding outputs from the chain source come as full previous transactions whose hash the phone checks against the previous txid, never as bare amounts. Where the source is not the owner's own node, block headers and inclusion proofs are checked too. Without a current chain source the phone works offline from the last synced state, refuses any check that needs fresher data (HOLD), and says how old its data is. A nonzero locktime or a block-based relative lock is checked against a tip synced within the last hour. Other checks accept a sync up to 24 hours old. Older data gives HOLD.

### 5.6 Decision

| Result | Meaning | What the app does |
| --- | --- | --- |
| **MATCH** | Every check passes under the stated assumptions | Shows the summary. After the owner confirms: in Relay mode, shows the rebuilt PSBT for the signer; in the later Gate mode, offers to broadcast. |
| **WAIT** | Every check passes except that a payee is in its cooling-off period or an amount is over a cap | Shows the summary with the reason and the release time. After the owner confirms, starts a timed hold. Releases nothing until it ends. |
| **HOLD** | No rule is broken, but evidence is missing or a soft rule needs the owner | Shows what is missing. Never approves. |
| **REJECT** | A rule is definitely broken | Shows the rule and evidence. Starts the mismatch response (§7) when the cause points to tampering. |

A crash, a timeout, an unreadable QR or an unsupported input is HOLD, never MATCH. Precedence is REJECT, then HOLD, then WAIT, then MATCH: a definite violation beats missing evidence, and either beats a timed hold.

**Timed hold.** When the owner confirms a WAIT, the phone records the unsigned txid, the reason and a release time durably, with the reservations (§5.2), before anything else. The release time is the later of 24 hours after Confirm, when a cap is exceeded, and the end of every involved payee's cooling-off period. Both must also have run on the time since the phone started (§3.1), so the release time shown is the earliest one. During the hold:

- The phone reminds the owner when the hold starts, after about an hour, and a few hours before release. The reminders run on the time since the phone started, like the hold. Each reminder repeats the summary (payee name, full address in groups of four, amount) and a **Cancel payment** button, with a short note that scammers often press for urgent payments.
- The owner can cancel at any time before release with one tap, without unlocking. Cancelling only makes things safer, so it needs no authentication. Cancel discards the transaction and releases its reservations.
- Nothing is shown to the signer. There is no way to end the hold early from the app.

At release the owner opens the payment, sees the summary again and unlocks the phone. The unlock comes last, so that a page left open releases nothing. The phone syncs its chain state before the unlock and re-runs every check after it, on the same bytes, with the hold record as evidence: the cooling-off and cap rules count as met for this txid once the release time has passed on both the phone's clock and the median time past of a freshly synced chain tip and the hold has run on the time since the phone started, and only for the exact transaction confirmed. The anti-fee-sniping lower bound on the locktime is taken from the tip at Confirm, since a day is about 144 blocks and would otherwise fail the tip − 100 bound. If an input has been spent meanwhile, a rule was tightened, or any other check now fails, the result is the new decision, never MATCH by default. Otherwise the result is MATCH and the phone shows the QR.

## 6. The summary screen

The summary is what the owner compares with the hardware wallet screen, so it must be checkable at a glance and must never show a value it did not compute from the bytes.

- First line: the decision and, for REJECT, HOLD or WAIT, the reason. The network, with anything other than mainnet highlighted.
- Each payee output: enrolled name, amount in BTC and sats, and the full address in groups of four characters, in the same grouping Trezor and Ledger use.
- Fee in sats and sat/vB, and the total leaving the wallet (debit).
- Change: amount and "returns to your wallet, internal address N".
- Self outputs: amount, "returns to your wallet, receive address N" and the full address in groups of four, so the owner can compare it with the device screen.
- Any unknown output, in red, with its full address.
- Each other payment to the same payee that the owner approved and that is not settled on chain yet, or whose approval or earliest release time was in the last day, unless it spends a coin of this one (then only one can confirm). A wallet that says the first payment failed and asks for it again from other coins gets a second payment. It does not change the decision.
- When coins would stay on an address the payment spends from, the amount left there (§4.6). It does not change the decision.
- A details section with every input in order (txid:vout and verified amount).
- For WAIT, the reason, the release time and a **Cancel payment** button (§5.6).
- In the later Mode C, a comparison prompt that walks the owner through the device screens in order.
- **Confirm** and **Not what I intended** buttons. Nothing is reserved or released before Confirm. Not what I intended discards the transaction and asks whether to treat the computer as compromised.

An unknown amount is shown as unknown, never as zero. Two transactions that differ only in output order give different summaries.

## 7. Mismatch response

These REJECT findings point to a compromised or broken computer: an unknown output (except change that another approved payment used, §5.3), change or self outside the window, a self output inside a payment (such as change to receive address 0/7), a time-based or unmatured relative timelock, owner derivation data on a payee or unknown output, a funding record that disagrees with its full previous transaction or the chain source, a disallowed sighash type, a payee amount that differs from an intended amount the owner entered, a signed transaction that differs from the approved one, and an invalid or non-canonical signature. A WAIT for a cap overrun or a new payee does not. For tampering findings the app:

1. Refuses, says what differed and shows the expected and actual values.
2. Tells the owner not to approve anything on the hardware wallet for this payment, and to treat the computer as compromised.
3. Locks payments in the later Compare and Gate modes for the enrolled account, because a wallet's own identifiers come from the computer and can be forged. Until the owner re-verifies the computer on the phone, payments need Relay mode (where the signer only sees what the phone rebuilds), or the owner may allow known payees only under a reduced cap. Self-only transfers stay allowed in every mode throughout, exempt from the debit caps and bounded only by the fee cap (§5.2), so the step 5 emergency spend always works.
4. Keeps a local record of the rejected bytes and the reason, which the owner can export as a report (§7.1).
5. If a signature already exists (the later Gate mode, or a signer that returns a transaction other than the approved one), advises the owner to spend the affected inputs promptly in a fresh, checked payment to one of their own addresses (a **self** output, §5.1), so the leaked transaction becomes invalid. Self payments need no payee enrollment, so the cooling-off delay does not apply.

### 7.1 Shareable report

The report lets someone else, such as a wallet maker, an exchange or an investigator, read what was refused and check part of it. It is written from a fixed list of fields, never by copying the PSBT and removing parts:

- report format and app versions, network, date, and the decision with each rule that failed, including the expected and actual values. For a rule about keys, derivation paths, fingerprints or payee names, the default report names the rule, the input or output and the field that differed, without the values;
- the unsigned transaction and its txid;
- each input's amount and script, and whether the phone verified it;
- each output's amount, address and class (payee, change, self or unknown);
- the height, hash and time of the chain tip used.

**Left out by default:** extended public keys, public keys, derivation paths, fingerprints, payee names and labels, and a payee address that the payment does not pay. The owner sees the exact contents before sharing. A separate choice, with a warning, adds those values and the account details that a full recheck with the command-line checker needs.

**Always left out:** signatures, witnesses and any signed transaction. A valid signed transaction in a report could be broadcast by whoever reads it. The phone's local record follows the same rule for anything it exports.

The addresses in a report still link the owner's coins, and a P2TR address contains its key. The screen says so. A reader can recompute the txid and addresses, look up the inputs and check the block. A reader cannot confirm the owner's payee book or rules, or that the report is honest, because the phone's owner could have written anything. The report is a record, not a certificate, and must not be described as proof that a payment was checked.

## 8. Threat model and claims

### 8.1 Attackers considered

This is the only current threat model of Aegis. The [promises](promises.md) say what must hold against these attackers, and which promises are broken today. Layer 1 and the repository have [a model of their own](../docs/threat-model.md).

| Attacker | In scope? |
| --- | --- |
| Malware with full control of the computer, including the wallet app and the USB link | Yes. The main case. |
| A tampered wallet web page (Suite web) | Later, advisory only (§3.3). Version 1 does not serve Suite. |
| Malware on the phone without root or system privileges | Partly. Hardware-keystore sealing (§4.2) and OS sandboxing apply. An app that draws over others could cover an address or amount with its own text. On Android 12 and later, Aegis has the system hide such windows. On Android 11 it can only refuse touches while it is covered, so text drawn after the last touch is not noticed. Another app's picture-in-picture window can cover a small part of the screen on Android 12 and later, and Aegis does not notice it. |
| Full compromise of the phone OS | No. It can change what the screen shows and what the app stores. The recipient and amount on the signer's own screen are the only check left, and an honest computer does not add one for a payment created on the phone (§3.5). |
| Compromise of both phone and computer | No. |
| A compromised, counterfeit or faulty hardware wallet, including one that leaks its seed through the signatures it makes | No. The phone checks that a signature is valid. It cannot see how the signer chose its secret numbers (§3.4). |
| A payee the owner enrolled who turns out to be a scammer | Partly. Aegis checks the payment matches the owner's intent, not that the intent is wise. The timed hold gives a deceived owner a day to notice before the first payment to a new payee, or one over a cap, can be signed (§5.6). |
| Malware on the computer that shows a false receive address | Yes, when the payer gets the address from the phone (§4.4). No when the address travels through the computer. |
| A chain source that hides transactions | Partly. Headers and inclusion are checked, but omission is not detected. It can make a used address look unused (§4.4) or understate exposed coins (§4.6). |
| Someone who can derive private keys from public keys | No. The app shows which keys are exposed and helps the owner reduce that (§4.6). It makes no claim to stop such an attacker. |
| An owner who decides to bypass the phone, or who plugs the Trezor into a computer | No. The signer can be fed directly (§3.1, §3.4). |
| Theft of the seed backup | No. The backup check (§4.5) shows that a backup works, not that it is secret. |
| A chain source that lies or does not answer | Yes. It can make Aegis wait or refuse, but must not get a payment approved (promise 8). |
| An older copy of the app's own files, or a save that fails | Yes (promise 7). Restoring the whole phone to an earlier state is not detected. |
| Someone who holds the unlocked phone | Partly. Changing payees, limits or the server and releasing a held payment need the owner's credential. Confirming a payment within the limits and cancelling one do not, and a signer is still needed to pay. |
| A false or altered copy of the app | Partly. Anyone can rebuild the published APK and compare it (promise 11). Aegis cannot protect an owner who installs another app that looks like it. |

### 8.2 Claims, against a fully compromised computer

These claims are for Relay mode, version 1's only mode, with a QR signer or a Trezor connected to the phone. They assume the phone is not compromised and the owner signs only what the phone shows or sends (§3.1). For a Trezor that means it is never unlocked for a computer: Aegis cannot enforce this, and no claim below holds for a payment signed through a computer (§3.4). For a payment created on the phone (§3.5) the computer takes no part.

| Claim | Relay |
| --- | --- |
| No signature exists for a payment to a non-enrolled external address | Yes |
| No signature exists for a payment to a payee before its cooling-off period ends, or for a payee amount or total debit above the caps before a 24-hour hold the owner could cancel | Yes |
| No signature exists for a fee rate above the fee cap (on the nominal size, §5.2) | Yes, this is REJECT |
| No signature exists whose total debit exceeds the caps through value sent to device-silent outputs such as far change | Yes, these are REJECT |
| Device-silent fields (change index, timelocks, version, RBF) match the rules in the signed transaction | Yes |
| A bad signed transaction is never broadcast | Yes, if the phone or a trusted path broadcasts |
| Tampering is detected and reported | Yes |
| An address on the Receive screen belongs to the enrolled account | Yes, as shown on the phone. Not after it passes through the computer (§4.4) |

The timed hold delays; it does not refuse. A person who confirms and then waits out the hold gets the payment. Every hold can be cancelled, and the reminders exist to make that likely.

The later Compare and Gate modes make no security claim against a malicious computer. In Compare, the computer can send the device bytes other than those the phone checked, and the owner's screen comparison is the only defence, which misses device-silent fields such as far change. In Gate, the signature already exists, and a compromised computer can broadcast it without the phone. Both help against a buggy or careless wallet and give a careful owner a second view. Their limits are described in §3.2 and §3.3.

### 8.3 Where the checker runs, and what the phone can and cannot isolate

- **Android.** The checker runs as native code inside the app sandbox. The payee book and rules are sealed under a Keystore key bound to user authentication (StrongBox where present). Android's Virtualization Framework (protected VMs) would isolate the checker from a compromised Android, but as of Android 16 and 17 its API is a system API: only apps signed with the platform key or preinstalled apps may create protected VMs, so a normal app cannot use it ([AVF API README](https://android.googlesource.com/platform/packages/modules/Virtualization/+/refs/heads/android17-release/libs/framework-virtualization)). Aegis will not claim pVM isolation unless that changes or a device maker ships the checker.
- **iOS.** No equivalent isolated environment is open to app developers. The checker runs in the app sandbox. The payee book is sealed under a Secure Enclave key with user presence required.
- **Both.** The normal OS draws the screen. A fully compromised phone can display MATCH for anything. This is why Aegis makes no claim once the phone is fully compromised. The recipient and amount on the signer's own screen are then the only check left.
- **Dedicated device.** If an owner wants the verifier isolated from a general-purpose OS, the same library can run on a small dedicated device with its own screen and camera. That is a later option, not part of this version.

### 8.4 What the proofs add, and what they do not

**Version 1 proof boundary, the same for P2WPKH and P2TR.** The Lean model and the Rust checker are on `main`; the app that uses them is not released. For both P2WPKH (BIP 84) and P2TR key-path (BIP 86) spends, the decision rules of §§5.1–5.3, 5.5 and 5.6, over a decoded PSBT, are proved in the abstract Lean model (`lean/aegis-checker`, #241). The signed-transaction checks (§5.4, #258), approval state (#257), byte parsing, hashing and BIP 32 derivation are tested in Rust only in version 1. Approval state also has a Lean model with proofs (#356); the Rust code is compared with it on traces, not proved. A Lean model of §5.4 comes after version 1. Dropping the account's own `GLOBAL_XPUB` before the rules run (§5.1#7) is outside the model and tested only. The features in §§4.4–4.6 and 7.1 and the nonce comparison in §5.4 change none of the modelled rules and are tested only. For both, the Rust checker that ships (`crates/aegis-check`, #250 and later PRs) is tested against that model's exported vectors and official BIP vectors, and against recorded Bitcoin Core output in differential tests (#286). They compare values and key lists for PSBT v0 and v2 (#446); the [aegis-cli README](../crates/aegis-cli/README.md) lists what they cover. It will not be proved equivalent to the model at Rust source or AArch64 binary level. The binary kernel proof below is phase 5 work (#268), after version 1, for both profiles.

The summary screen (§6) carries no verification badge. The difference between model-proved rules and implementation-tested code is stated here, in §9 and in the [roadmap](roadmap.md), and must be stated in the app's About or help text, for both script types, before release.

The kernel proof (§9, phase 5) will say: on every input, the pinned AArch64 kernel returns MATCH only for bytes that satisfy the frozen rules relative to the `Instruction` and `Evidence` it is given. It rules out a bug in the kernel's own transaction decoding or arithmetic turning an attacker's transaction into MATCH. It does not show that the signer reads the same bytes the same way: a proof about our parser says nothing about the signer's parser. The canonical rebuild in Relay (§3.1) narrows that gap, because the signer parses a PSBT the phone wrote around the exact matched transaction, but it does not close it. It does not rule out a bug in the code outside the kernel that parses the PSBT, derives addresses or binds funding evidence: a wrong amount or script passed in would be judged correctly against the wrong facts. That code is checked at source level and by differential tests (§9), and the theorem states the decoded-input assumption. The Lean specification of the rules (#241) proves properties of a Lean model of the checker, not of the shipped code. The Rust reference checker (#250) is tested against that model's exported vectors, not proven equal to it ([verification.md §3 step 4](verification.md#3-active-payment-verification-plan)). It says nothing about the screen, the camera, the QR decoder, the person's comparison, the hardware wallet or the phone OS. Those are covered by testing and by the threat model above.

## 9. Verification

The proof obligations in [verification.md](verification.md) carry over with these placements. They are phase 5 proof targets (#268): version 1 proves none of them and covers them with unit tests, vector tests and differential tests against Bitcoin Core.

| Contract | Where it applies in the phone verifier |
| --- | --- |
| P1 Payment integrity | Payee and change classification (§5.1, §5.2), generalised from one payee to every non-change output in the payee book |
| P2 Conservation | Fee and debit (§5.2) |
| P3 Authority | Payee book, rules and enrolled account as the authenticated instruction |
| P4 Presentation | The summary screen (§6), including network and ordered inputs, to be proved in phase 5 to round-trip through an independent reader |
| P5 Execution integrity | Relay release of a PSBT rebuilt from the approved bytes (§3.1) and the signed-transaction checks (§5.4) |

The binary proof stays limited to the decision kernel, as agreed in [verification.md §3](verification.md#3-active-payment-verification-plan). Phones run AArch64, so when the phase 5 kernel is pinned it must be the same code the app ships, not a stand-in. Version 1 claims no pinned, proved kernel. QR decoding, PSBT map parsing, BIP32 derivation, the screen and broadcasting stay outside the binary proof. In version 1 they are checked by unit tests, vector tests and differential tests against Bitcoin Core; source-level reference definitions (#252) and bounded checks are phase 5 work.

Version 1 is to support P2WPKH and P2TR key-path spends in Relay mode, because many current wallets default to P2TR. Both profiles have the same version 1 target boundary (§8.4): the §§5.1–5.3, 5.5 and 5.6 decision rules proved in the abstract Lean model (#241); §5.4, approval state, byte parsing, hashing and BIP 32 tested in Rust only (approval state also has its own Lean model with proofs, #356, which the Rust code is compared with on traces); and the Rust checker tested against the model's vectors, official BIP vectors and Bitcoin Core differential tests. `PaymentGuaranteesSpec.lean` and the pinned AArch64 kernel proof, covering P2WPKH and P2TR over the full §5.2 policy table, move to phase 5 (#268).

## 10. What carries over

| Existing work | Role now |
| --- | --- |
| [verify.py](payments/experiments/regtest/verify.py) `pre_sign` / `post_sign` | Reference behaviour for §5. Generalised from plain transactions to PSBT input, from one fixed profile to the rules in §5.2. |
| Regtest harness, Trezor emulator recordings, test codec | The reference builder and test bed. Produces PSBTs and signed transactions for the phone checker. The recordings are test vectors for phone-hosted Trezor signing (§3.4), but the codec stays test tooling and product code does not reuse it. |
| [PaymentGuaranteesSpec.lean](payments/PaymentGuaranteesSpec.lean) P1–P5 | Proof targets, placed as in §9. |
| Merged AArch64 amounts proof (#219/#221) and the ProofLib V2 measurement plan | Kernel proof track, unchanged. |
| Lean rule specification (PR #241) and Rust reference checker (PR #250) | The Lean model states the §5 rules and proves properties of them; its exported vectors are the Rust checker's test oracle. The Rust checker is vector-tested, not proven. Both need the WAIT decision and the timed-hold evidence from §5.6. |
| P01 malicious-host cases | Acceptance tests, committed in phase 1 with an answer key written before the checker. Under the default settings, every case except two must end in REJECT or HOLD in Relay mode (or WAIT, where a case's only fault is a cap or a new payee). The two exceptions MATCH by design, and the key records them: case 4 (a payment to an enrolled payee raised from 50,000 to 58,000 sats, inside every cap) is caught by the owner, because the phone summary shows the real amount, unless the owner entered an intended amount, which turns it into REJECT; case 21 (RBF signalled) is harmless, because fee bumping cannot redirect funds, and gives HOLD only if the owner has turned RBF off. |

The Aegis desktop app is now optional: a reference builder for people who want every step from building to broadcast checked, not the product's front door.

## 11. Work plan

| Phase | Deliverable | Exit criterion |
| --- | --- | --- |
| 0 | This specification reviewed under AGENTS.md §1.7 | Two counted passes; open questions in §13 answered or deferred by name |
| 1 | `aegis-check` library (Rust, `no_std` kernel plus a std reader for PSBT v0 and v2) and a command-line checker | All 31 P01 cases and the regtest recordings give the decision in the answer key; differential tests against Bitcoin Core `decodepsbt` and `analyzepsbt` agree on every field the checker reads |
| 2 | Android prototype (version 1): QR scan (BC-UR, BBQr), file and paste input, payee book, rules, summary, timed hold, Relay with QR signers on testnet and regtest | Sparrow + two QR signers run end to end; every P01 case gives the answer-key decision; the timed hold survives reboot, clock change and app kill; a user trial with at least five people records whether they read the summary and whether reminders lead to cancels in staged scam scenarios |
| 2b | Trezor over USB on Android (version 1, §3.4): Safe 3 first, then Safe 5, Model T and Model One, then Safe 7 | The [brief](trezor/BRIEF.md) is merged before any codec code; each model signs P2WPKH and P2TR payments on its emulator; a real Safe 3 completes a test-network payment; every P01 case gives the answer-key decision with a Trezor as signer; each model listed as supported has signed on at least one real device |
| 2c | Payments created on the phone (version 1, §3.5) | Every payment the builder makes passes the unchanged checker, and a builder made to misbehave in tests is refused by it |
| 2d | Receiving, backup check, exposed keys and shareable report (version 1, §§4.4–4.6, 7.1), the address-type check (§4.2) and the nonce comparison (§5.4) | Every acceptance test in §11.1 passes; the user trial in phase 2 includes these screens |
| 3 | Later advisory modes: Compare for PSBT-exporting desktop wallets, Gate for Trezor Suite (installed and web) and a Ledger route | Confirm the current Suite and Live behaviour on real releases first; document exactly what each wallet holds back; label both modes advisory in the app |
| 4 | iOS app | Same acceptance set as phase 2 |
| 5 | `PaymentGuaranteesSpec.lean` and the AArch64 kernel proof for P2WPKH and P2TR over the policy table in §5.2 (#268) | Checked proof or a published obstruction, replayed independently |
| 6 | Ledger with the phone as host, and Bluetooth for the Trezor Safe 7 | Transport and licence review per device family |

Phases 1, 2, 2b, 2c and 2d are the critical path for version 1. Phase 5 may start alongside them, but it exits after version 1.

### 11.1 Acceptance tests for phase 2d

Expected addresses and keys come from published BIP 32, 84 and 86 vectors or from Bitcoin Core, never from the code under test.

| Feature | Must pass | Must refuse or warn |
| --- | --- | --- |
| Address types (§4.2) | The five standard types enroll on their own network | A `bc1z` address, another unknown witness version, and a version 1 address whose program is not 32 bytes are refused with a reason, whether scanned or typed. An entry of such a type already in stored state loads, stays visible and is marked unusable |
| Receiving (§4.4) | The first address of an empty account, and the next one after a gap, match the vectors; the same address is not offered twice, including after the app is killed as soon as it is shown | No address outside the window, or more than 20 past the highest one with a confirmed payment when the window is raised; an address with only an unconfirmed payment is skipped and does not move that limit; a stale or missing sync shows the warning; a Trezor that returns a different address stops the screen |
| Backup check, Trezor (§4.5) | On the Safe 3 emulator and a real Safe 3: correct words pass, with and without a passphrase | One wrong word, a valid backup of another seed, a wrong passphrase, a different device at step 1 or 3, a cancel and an unplugged cable never pass; a device with no finished backup, or with a recovery or check already under way, or that does not report that state, is refused before the check is sent; the message encoder has no way to express a wipe or a normal recovery |
| Backup check, spare signer (§4.5) | The same account scanned from a second signer passes | A different key, fingerprint, path or script type, or mainnet against a test network, fails and names the difference; every pass carries the note that the phone cannot tell which device showed the account |
| Recovery card (§4.5) | Holds exactly the listed fields | A scan of the output finds no extended key, no recovery word and no public key outside the address itself (a P2TR address encodes one) |
| Exposed keys (§4.6) | Totals match hand-worked histories: never spent, spent and emptied, spent then paid again, partly spent, spend still unconfirmed, a spend replaced by one that drops an input (with both listed, and after the first is no longer listed), an invented unconfirmed spend that carries no matching key and is later dropped, P2TR | The leftover warning never changes the decision of any existing vector |
| Coin selection and move (§3.5, §4.6) | Spends every worthwhile coin on each chosen address; a move has one self output and passes the unchanged checker | A coin costing more than it is worth is left out; a fee-cap conflict shows the warning; a move is not offered when the fee would use up the coins |
| Nonce comparison (§5.4) | Normal multi-input payments and a rescan of the same result pass, also when the known history holds an invalid signature with the same nonce and a copy of an earlier payment with a changed `scriptSig` and txid | Fixed test keys that repeat a nonce within one transaction, across two transactions, and across two addresses of one account are REJECT without the §7 computer advice, for ECDSA and BIP 340, also when the earlier signature comes from a chain sync or only from the phone's own record. Earlier signatures that were altered are counted in the result, and a missing history is stated |
| Report (§7.1) | Contents equal a reviewed expected file for each kind of refusal | With recognisable keys, names, paths and signatures planted in the input, none appears in the default report, including when they are what the failed rule compared (such as owner derivation data on a payee output), and no signature or witness appears in either form |
| Receiving with no address left (§4.4) | With every new address given out, the oldest one with no known payment is shown and labelled as given out before | A server that reports an unconfirmed payment to every address in the window gets no address shown, with or without earlier given-out ones; a sync with an honest server offers one again |

## 12. Later options, out of scope here

- **Delay that binds a determined owner.** The timed hold lives on the phone (§3.1). A delay that holds even against the owner, or against someone with their signer, needs coins on a script that enforces it, which version 1 rules out.
- **Chain watcher with rescue.** The phone or a server watches the owner's addresses and alerts on any spend the phone never approved. A pre-signed rescue transaction could race an attacker who holds the key. A race is not a guarantee, so this is an alert feature first.
- **Opt-in vault or co-signer.** For owners willing to move coins, a 2-of-2 with a policy co-signer, or a timelocked vault, turns the kernel's MATCH into a gate on a signature rather than on the owner's approval. That is the enforcement boundary verification.md §3 step 5 describes. It needs its own specification.
- **Dedicated verifier device.** A single-purpose offline device, for example a small x86-64 Linux machine with a camera and a screen, could run the same checker for owners who will keep one. Its gain over a phone is isolation from a general-purpose operating system and its other apps. It needs its own specification, including how chain evidence (§5.5) reaches a device with no network. One candidate is a chain-evidence bundle carried by QR or file beside the PSBT: an untrusted computer packages the block headers from the device's checkpoint to the tip, the previous transactions and their inclusion proofs, and the device checks proof of work, difficulty and inclusion itself. The same bundle could let the phone run without network access. It would relax the §5.5 rule that chain state never comes from the computer, so that specification must settle at least four points: how the bundle authenticates itself; completeness, since inclusion proofs cannot show that the computer left out a used index or a spend; the minimum cumulative work relative to the checkpoint's age, with checkpoints that only move forward and only to an ancestor buried under enough confirmation work, so that a natural stale tip cannot strand the device, against a low-work fork whose headers carry forged times; and how an offline device learns that the tip is recent and that no recent block was withheld. The phone stays the product, because it is the independent device every owner already has.
- **Other assets and networks.** Bitcoin only.

## 13. Open questions

1. (Later modes.) Does the current Trezor Suite release export an unsigned PSBT for a standard send, and does the Broadcast switch exist in the web version? (Affects Mode G vs Mode C for Suite users.)
2. (Later modes.) Does Ledger Live's own send flow allow signing without broadcast? Is a Live App using `bitcoin.signPsbt` with `broadcast: false` an acceptable route?
3. Which QR formats to support first: BC-UR `crypto-psbt` covers Sparrow, Keystone, Jade, SeedSigner, Passport and Nunchuk; BBQr covers Coldcard Q.
4. Chain source for the phone (needed in every mode, §5.5): the owner's own node, a chosen public Electrum server, or both. This is an integrity question as well as a privacy one: a public server can lie about history and confirmations unless headers and inclusion proofs are checked, and a short reorg can undo a conflicting spend.
5. Backup and phone replacement: how the sealed payee book and rules move to a new phone without letting a stolen backup add payees.
6. Library licence and the QR and PSBT dependencies, checked against [deny.toml](../deny.toml). `rust-bitcoin` and `secp256k1` are licensed CC0-1.0, which the allowlist does not include. Phase 1 needs a decision: amend the allowlist (a G1-locked change to `deny.toml` that needs maintainer approval) or keep a separately written PSBT, BIP32 and signature-check layer.
