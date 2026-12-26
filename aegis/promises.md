# The Aegis promises

[Continuon Aegis](README.md) · The promises and their limits were approved by the project's owner, `@richardmentormatch`, on 25 December 2026, and last changed with the owner's approval on 26 December 2026

Eleven sentences that must always be true of the Aegis Android app, whatever a computer, a server, a scammer or a crash does. Every rule, screen and test is checked against them. A change that breaks a promise does not merge.

**These are requirements, not claims that the app meets them today.** All eleven were broken on `main` at `eb43d29`. [Where each promise stands](#where-each-promise-stands) says how, and which parts are proved, tested or neither.

How to use this page:

- **A rule that stands only in the specification stays in force.** The promises add to it and do not replace it.
- **Changing a promise** or one of its limits needs the owner's explicit approval, recorded in the pull request. Updating the status table does not: a pull request that closes a finding edits its row.
- **When it disagrees with the [specification](phone-verifier.md)**, the promise wins, and the specification is corrected in the pull request that changes the code. Promises 2, 3, 4, 5 and 8 go further than the specification, as noted there. Promises 7, 10 and 11 also cover things it does not mention: an older copy of the files, logs and screenshots, and how an APK is checked.
- **A pull request that changes how Aegis behaves** says which promises it touches and adds a test that fails if one of them is broken.

## The promises

### 1. Only to people you chose

**Nothing reaches the signer unless every output goes to an address you enrolled on this phone, or back to your own wallet.** The address you compared is the address that is saved, and your own addresses can never be saved as someone else's. (Specification §4.2, §5.1, §5.2)

- Limit: an address you got from a computer, an email or an invoice may already have been swapped. Check it with the payee another way.
- Limit: Aegis cannot tell that a payee you enrolled is a scammer. Promise 2 gives you time to notice.
- Limit: it recognises your own addresses up to 1,000 past the last one used.

### 2. A day to change your mind

**A payment to a newly added address, a payment over your limits and any loosening of your rules waits at least 24 hours. You can cancel a waiting payment with one tap, without unlocking the phone.** Nothing shortens the wait, including a new name, a restart or a changed clock. (§3.1, §4.2, §4.3, §5.6)

- Goes further than the specification: §3.1 accepts that a phone clock set back, together with a server that hides the newest blocks, can skip the wait. This promise does not, so it counts as broken until that is settled.
- Limit: Bitcoin's own clock is loose, so a wait can end about one hour early, and seldom close to two.
- Limit: it delays a payment and does not forbid it. An owner who waits out the day gets the payment.
- Limit: cancelling without unlocking works from the reminder, so notifications must be on for it.

### 3. Your limits hold

**A fee above your cap is refused. Everything you approved counts towards your limits until its period ends, whatever happens to the payee's name.** An approval stops counting early only in two cases: you cancelled it before release and it is not known to be on chain, or another payment provably spent the same coins. (§5.2)

- Goes further than the specification: what was approved to an address keeps counting after the payee is removed, renamed or added again.
- Limit: transfers to yourself do not count. Only the fee cap applies to them.
- Limit: a payment signed without the phone counts only once the phone sees it on chain.

### 4. Change comes home

**Change goes only to your own unused change addresses, close enough for any wallet to find again. The fields a signer does not show you, such as time locks, follow the rules.** A change address that was unused when you confirmed stays allowed until the payment is released. (§5.2, §5.3)

- Goes further than the specification: §5.3 refuses a waiting payment if its change address is paid before the release, and its window of 20 is wider than some wallets look.
- Limit: if you raise the change window, other wallets may need the same setting to find your change.
- Limit: a server that hides a payment can make a used address look unused. The coins stay yours.

### 5. The signer gets exactly what you approved

**The signer receives the transaction you confirmed, byte for byte. A signed result that differs, is invalid or repeats a secret number from a different signature the phone knows is never sent or handed on.** The phone saves its record of a signature before it passes the payment on. (§3.1, §5.4)

- Goes further than the specification: if that record cannot be saved, the payment is not passed on. A phone with full or broken storage cannot send until that is fixed.
- Limit: a dishonest signer can leak its seed in ways no phone can see.
- Limit: a signer that is fed directly from a computer skips the phone.

### 6. The screen tells the truth

**Every screen, notification and report shows exactly what was decided: payee, full address, amount, fee, change, network and time.** Nothing is cut off, hidden, rounded or passed off as something else, whatever a payee name or a server's text contains. What the phone did not verify is marked as not verified. (§6, §7.1)

- Limit: a report leaves out payee names unless you add them, and a reminder shows only the payee, address and amount.
- Limit: on Android 11 another app can draw over Aegis after your last touch. On Android 12 and later, a small floating video window can cover part of the screen.
- Limit: an app you gave Accessibility access can draw over Aegis and press its buttons, on any Android version.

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

- Limit: an account code scanned from a computer may already be someone else's. Compare the first address on your signer before you receive coins.
- Limit: an address you send through a computer can be swapped on the way.
- Limit: with a second signer, the check also passes if the original signer or a computer wallet shows the account, without any restore.
- Limit: a passed backup check does not show that nobody else has a copy.

### 10. Your secrets stay yours

**Aegis never asks for a recovery word, passphrase or private key. Reports, logs, notifications, files and screenshots reveal no more than the specification lists.** Nothing is shared until you have seen exactly what it contains. (§4.5, §7.1)

- Limit: the addresses in a report you share still link your coins together.

### 11. The app you install is the app that was reviewed

**An APK is called ready to install only if anyone can rebuild it from public code and everything in it is on a reviewed list.** Anything the check cannot read or does not recognise is a failure. (Release gate: [android/README.md](android/README.md), "Safety gate")

- Limit: the check covers the file that was reviewed. It cannot see whether the file you downloaded was swapped on the way.
- Limit: this does not show that the reviewed code is free of mistakes.

## What the promises assume

The phone's operating system is not fully compromised, the recovery words have not been stolen, and the owner signs only what the phone shows. The full list of attackers is in the specification, §8.1. The promises cover the Android app. The command-line tool is for testing and makes none of them.

## Where each promise stands

Status at `eb43d29`, 25 December 2026. F-numbers are findings from the review in [#686](https://github.com/post-quantum-reserve/core/issues/686). The table also covers the two open clock items in [#631](https://github.com/post-quantum-reserve/core/issues/631) and the breaks found by the review of the promises in [#696](https://github.com/post-quantum-reserve/core/issues/696), checked at `f7ffee3f`. "Rules proved" means proved about the [Lean model](../lean/aegis-checker/README.md). The shipped Rust code is tested against that model, not proved (specification §8.4). The [promise machine](android/jni-smoke/promises/README.md) runs random long histories with failed saves, restarts, moved clocks and a lying server through the real app code, for promises 1 to 10. Each break below that it can show is an expected failure there, and CI asks for its text here to go once it is fixed. What the machine does not cover is in its README, first of all the screens.

| Promise | Broken today by | Checked today | Still missing |
| --- | --- | --- | --- |
| 1. Payees | A pasted payment link can make the owner compare the wrong last eight characters (F-02) | Rules proved; Rust tests of payments and enrollment; promise machine | One shared address check for the app, the QR reader and the command line |
| 2. Waiting | A phone clock set back, together with a server that hides the newest blocks, dates a new payee, hold or loosening in the past, back to the last honest sync. On a new install it can be any time after the built-in checkpoint. The day is then already over (#631, specification §3.1). A phone clock far ahead, together with blocks from the future, puts a loosened limit in force within minutes (#631) | Rules proved for right clocks; 6,000 random steps on approvals; promise machine | A source of time that someone deceiving the owner cannot change |
| 3. Limits | Adding a payee again under a new name resets its limits (F-16); cancelling a payment already on chain stops it counting for good (F-37), and so does removing its payee; the clock trick of promise 2 also skips the day of an over-limit payment and the daily limit (#631) | Rules proved, with F-16's mistake in them; promise machine | Corrected Lean rule |
| 4. Change | Change is accepted up to 20 unused addresses ahead, but Electrum looks only 10 ahead, so after a restore it does not show those coins until its setting is raised; a waiting payment is refused at release if its change address got a confirmed payment meanwhile (#696) | Rules proved, but for a window of 20 and without the sentence on waiting payments; Rust compared with recorded Bitcoin Core output; promise machine, with the same two gaps | The same histories with a Taproot account |
| 5. Signing | No known break | Rust tests, published signature cases, a lying signer; promise machine | A Lean model of the signed check |
| 6. Screen | A line break in a payee's name can hide the amount and address in a notification (F-03); smaller faults in warnings, dates, very large numbers, unverified amounts and server text (F-09, F-10, F-11, F-15, F-35, F-38) | Tests of the summary text and reports; promise machine | Reading each screen back and comparing it with the decision |
| 7. Failures | The clock case of promise 2; two odd clock settings are misread (F-23, F-24) | Lean model of approvals; restart test on Android; promise machine | The same on a real phone, with its own storage and Keystore |
| 8. Servers | Old data can pass as fresh (F-12, F-35), also for a few hours too long after a sync with the phone clock ahead (found by the promise machine); after a sync with the phone clock far ahead and blocks from the future, an honest sync does not put things right (#631) | Tests with a lying server; promise machine | Blocks from the future in random histories |
| 9. Account | Three parts of Aegis accept different account descriptions (F-13) | Tests against known addresses; backup check tests; promise machine | One reader for account descriptions; a comparison on the signer before Receive shows an address, also with a QR signer (#696) |
| 10. Secrets | Dialogs can be screenshotted (F-14); one report shows an address it should leave out (F-38) | Leak test for reports; promise machine | Dialogs, notifications and files |
| 11. Release | The check skips some code, files and settings (F-04, F-17 to F-22, F-31) | Release checks with tests | Harmful test APKs that must fail |

The other findings of #686 break no promise. F-28, F-29, F-30, F-32, F-33, F-34 and F-36 are open and still get fixed: none can cost coins, hide something or release a payment. F-01 (#687), F-05, F-06 (#695) and F-07 are fixed. F-08, F-25, F-26 and F-27 work as reported, but are documented limits or cannot be reached.
