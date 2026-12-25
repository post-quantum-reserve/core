# The Aegis promises

[Continuon Aegis](README.md) · Approved by the project's owner, `@richardmentormatch`, on 25 December 2026

Eleven sentences that must always be true of the Aegis Android app, whatever a computer, a server, a scammer or a crash does. Every rule, screen and test is checked against them. A change that breaks a promise does not merge.

**These are requirements, not claims that the app meets them today.** Nine of the eleven are broken on `main` at `eb43d29`. [Where each promise stands](#where-each-promise-stands) lists how, and which parts are proved, tested or neither.

How to use this page:

- **Changing a promise** or one of its limits needs the owner's explicit approval, recorded in the pull request. Updating the status table does not.
- **When it disagrees with the [specification](phone-verifier.md)**, the promise wins, and the specification is corrected in the pull request that changes the code. Three promises go further than the specification: 3, 5 and 8, as noted there.
- **A pull request that changes how Aegis behaves** says which promises it touches and adds a test that fails if one of them is broken.

## The promises

### 1. Only to people you chose

**Nothing reaches the signer unless every output goes to an address you enrolled on this phone, or back to your own wallet.** The address you compared is the address that is saved, and your own addresses can never be saved as someone else's. (Specification §4.2, §5.1, §5.2)

- Limit: Aegis cannot tell that a payee you enrolled is a scammer. Promise 2 gives you time to notice.
- Limit: it recognises your own addresses up to 1,000 past the last one used.

### 2. A day to change your mind

**A payment to a new payee, a payment over your limits and any loosening of your rules waits at least 24 hours. You can cancel a waiting payment with one tap, without unlocking the phone.** Nothing shortens the wait, including a new name, a restart or a changed clock. (§3.1, §4.2, §4.3, §5.6)

- Limit: Bitcoin's own clock is loose, so a wait can end about one hour early, and seldom close to two.
- Limit: it delays a payment and does not forbid it. An owner who waits out the day gets the payment.

### 3. Your limits hold

**A fee above your cap is refused. Everything you approved counts towards your limits until its period ends, whatever happens to the payee's name.** An approval stops counting early only in two cases: you cancelled it before release and it is not known to be on chain, or another payment provably spent the same coins. (§5.2)

- Goes further than the specification: what was approved to an address keeps counting after the payee is removed, renamed or added again.
- Limit: a payment signed without the phone counts only once the phone sees it on chain.

### 4. Change comes home

**Change goes only to your own unused change addresses, close enough for any wallet to find again. The fields a signer does not show you, such as time locks, follow the rules.** (§5.2, §5.3)

- Limit: a server that hides a payment can make a used address look unused. The coins stay yours.

### 5. The signer gets exactly what you approved

**The signer receives the transaction you confirmed, byte for byte. A signed result that differs, is invalid or repeats a secret number the phone has on record is never sent or handed on.** The phone saves its record of a signature before it passes the payment on. (§3.1, §5.4)

- Goes further than the specification: if that record cannot be saved, the payment is not passed on.
- Limit: a dishonest signer can leak its seed in ways no phone can see.
- Limit: a signer that is fed directly from a computer skips the phone.

### 6. The screen tells the truth

**Every screen, notification and report shows exactly what was decided: payee, full address, amount, fee, change, network and time.** Nothing is cut off, hidden, rounded or passed off as something else, whatever a payee name or a server's text contains. What the phone did not verify is marked as not verified. (§6, §7.1)

- Limit: on Android 11 another app can draw over Aegis after your last touch. On Android 12 and later, a small floating video window can cover part of the screen.

### 7. Failures never say yes

**A crash, a restart, a failed save, an older copy of the files or a changed clock never turns a refusal or a wait into an approval, and never loses an approval already on record.** The app shows nothing as done before it is saved. (§5.2, §5.6)

- Limit: restoring the whole phone to an earlier state is not detected.

### 8. Servers can delay, never decide

**A lying server can make Aegis wait or refuse, but it cannot get a payment approved. What it has not proved changes nothing for good: after the next sync with an honest server, everything works again.** Data older than the specification allows is never used as if it were fresh. (§4.4, §4.6, §5.5)

- Goes further than the specification: only a payment proved to be in a block, or one with a valid signature, marks an address as having a public key for good. If a server later drops an unproved payment, the app may treat its address as unexposed again.
- Limit: a server can hide payments. The app says how old its data is, and never claims it is complete.
- Limit: test networks have weaker proof, or none on Signet.

### 9. Your account is yours

**Every address on the Receive screen belongs to the account you enrolled, and a backup check passes only for that account.** An account description that is incomplete or unclear is refused, the same way everywhere. (§4.1, §4.4, §4.5)

- Limit: an address you send through a computer can be swapped on the way.
- Limit: a passed backup check does not show that nobody else has a copy.

### 10. Your secrets stay yours

**Aegis never asks for a recovery word, passphrase or private key. Reports, logs, notifications, files and screenshots reveal no more than the specification lists.** Nothing is shared until you have seen exactly what it contains. (§4.5, §7.1)

- Limit: the addresses in a report you share still link your coins together.

### 11. The app you install is the app that was reviewed

**An APK is called ready to install only if anyone can rebuild it from public code and everything in it is on a reviewed list.** Anything the check cannot read or does not recognise is a failure.

- Limit: this does not show that the reviewed code is free of mistakes.

## What the promises assume

The phone's operating system is not fully compromised, the recovery words have not been stolen, and the owner signs only what the phone shows. The full list of attackers is in the specification, §8.1. The promises cover the Android app. The command-line tool is for testing and makes none of them.

## Where each promise stands

Status at `eb43d29`, 25 December 2026. Findings are from the review in [#686](https://github.com/post-quantum-reserve/core/issues/686). "Rules proved" means proved about the [Lean model](../lean/aegis-checker/README.md). The shipped Rust code is tested against that model, not proved (specification §8.4). No test yet runs random long histories with failed saves, restarts and lying servers together through the real app code.

| Promise | Broken today by | Checked today | Still missing |
| --- | --- | --- | --- |
| 1. Payees | F-02 | Rules proved; Rust tests of payments and enrollment | One shared address check for the app, the QR reader and the command line |
| 2. Waiting | No known break | Rules proved; 6,000 random steps on approvals | Payee and rule changes, failed saves and moved clocks in those histories |
| 3. Limits | F-16, F-37 | Rules proved, with F-16's mistake in them | Corrected Lean rule; histories that remove and add payees again |
| 4. Change | No known break | Rules proved; Rust compared with recorded Bitcoin Core output | Histories in which a server hides payments |
| 5. Signing | F-07 | Rust tests, published signature cases, a lying signer | A Lean model of the signed check; a failed save after signing |
| 6. Screen | F-03, F-09, F-10, F-11, F-15, F-35, F-38 | Tests of the summary text and reports | Reading each screen back and comparing it with the decision |
| 7. Failures | F-05, F-23, F-24 | Lean model of approvals; restart test on Android | The app's real storage code, with a save failing at every step |
| 8. Servers | F-06, F-12, part of F-35 | Tests with a lying server | Return to an honest server after every lie |
| 9. Account | F-13 | Tests against known addresses; backup check tests | One reader for account descriptions |
| 10. Secrets | F-14, part of F-38 | Leak test for reports | Dialogs, notifications and files |
| 11. Release | F-04, F-17 to F-22, F-31 | Release checks with tests | Harmful test APKs that must fail |

F-28, F-29, F-30, F-32, F-33, F-34 and F-36 are open too, but break no promise.
