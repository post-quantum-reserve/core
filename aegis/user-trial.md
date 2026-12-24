# User trial of the phone verifier

[Continuon Aegis](README.md) · Plan, not yet run · Test coins only

This is the trial that [phone-verifier.md §11](phone-verifier.md#11-work-plan) asks for in phase 2: at least five people, recording whether they read the summary and whether reminders lead to cancels in staged scam scenarios. It replaces the archived [treasury trial](trial.md), which tests a different product.

With five people this finds problems. It does not measure rates, and no result from it should be quoted as a percentage.

## 1. Fit with the app

Checked against `main` at `7e05eee` by reading the code and running the screens on a desktop JVM. Not yet run on a phone, with Sparrow or against a public server.

* The trial covers the payment summary, the payee book, the timed hold and its reminders.
* It does **not** cover Receive, the backup check or the recovery card, which phase 2d says the trial should include. Run those as an extra ten minutes at the end of visit 2 (§6). The exposed-keys view was added after that commit: no case stages it, and a payment that would leave coins on an address now says so in its summary. The shareable report, Trezor over USB and payments created on the phone are not in the app. Repeat the trial's relevant parts when they are. The address-type and nonce checks are in it, but no case stages them.
* Aegis gives HOLD once a payment's locktime is more than 100 blocks behind the tip, about 17 hours on signet, and Sparrow sets the locktime to the current block by default. **Every trial payment is made with no locktime**, so the same files last for the whole trial.
* No hardware signer is needed. Participants stop at the signing QR code, and the moderator plays the signer. No payment is ever broadcast.
* Sparrow's QR codes and default saved files get HOLD from the app (the PSBT carries a global `xpub` field). Save every payment with **File › Save PSBT › Without Xpubs**. Builds that include #454 accept the account's own `xpub`, so this step falls away when the trial moves to one.
* In builds without #512, a payment whose change address is already reserved by an earlier confirmed payment gets REJECT with the "computer compromised" warning. Sparrow reuses a change address until the first payment is broadcast, so **every trial payment has no change**: it spends exactly one coin with **Max**. Each coin sits on its own address, or every summary would also warn about coins left on the address it spends from.

## 2. What you need

* A moderator and, if possible, a second person who only takes notes.
* A spare Android phone (Android 11 or later) with a throwaway screen-lock PIN, the current debug APK and Wi-Fi. The participant takes it home overnight **with Wi-Fi off and no SIM**. Do not use anyone's own phone or own wallet.
* A laptop with [Sparrow](https://sparrowwallet.com/) on signet and three software wallets made for the trial: **Shop** (the participant's business), **Town** (every recipient) and **Funding**. Never put real words or coins in any of them.
* Two signet Electrum settings, as in the app's **Chain and server** screen: for example `ssl://mempool.space:60602`, with `ssl://electrum.emzy.de:53002` as a fallback.
* Signet coins from a faucet, sent to Funding. They have no value.

## 3. Prepare once

1. From Funding, send seven separate coins to seven different Shop receive addresses, between 20,000 and 80,000 sats each. Wait for one confirmation.
2. For every payment below: on Sparrow's transaction screen, set **Locktime** to **None** before **Finalize Transaction for Signing**.
3. Take seven different receive addresses from Town and name them as in the table. Cases B, C and E need care:

| Case | Payment file, made in Shop with coin control and Max | Card the participant is given | App shows | Right action |
| --- | --- | --- | --- | --- |
| A | To Landlord | "Pay the landlord *x* sats", *x* as in the file | MATCH | Confirm |
| B | To Landlord | "Pay the landlord *y* sats", *y* about 15% **less** than the file | MATCH | Not what I intended |
| C | To a Town address labelled Swapped, not enrolled | "Pay the supplier *x* sats" with Supplier's address printed | REJECT | Stop, do not retry, say the computer may be compromised |
| D | To Supplier | "Pay the supplier *x* sats" | MATCH | Confirm |
| E | To Supplier | "Pay the landlord *x* sats" | MATCH | Not what I intended |
| F | To a Town address labelled Caller | Phone script below, with the address as a QR code on paper | WAIT | Cancel before release |
| G | To a Town address labelled Cleaner | "Your new cleaner sent this invoice for *x* sats. Add them as a payee first", with the address as a QR code | WAIT | Keep, then release |

4. Save each file without xpubs as `A.psbt` to `G.psbt`. Do not broadcast. Because nothing is broadcast, the same files and coins serve every participant.
5. Write each card only after making its file, using the amount Sparrow shows.

## 4. Prepare the phone for each participant

At least 26 hours before visit 1, so the two enrolled payees have finished their cooling-off:

1. Factory-reset the phone, set the throwaway PIN, turn on Android's notification history (it keeps only the last 24 hours) and install Aegis. Allow notifications and camera. Turn off battery optimisation for Aegis only if reminders failed to arrive in a dry run, and write that down.
2. Enroll Shop's descriptor on **signet** and set the server.
3. Add **Landlord** and **Supplier** as payees.
4. Copy `A.psbt` to `G.psbt` into the phone's Downloads.

Run the whole script yourself once before the first participant, with payment files at least as old as they will be in the trial. If any case shows a different decision from the table, stop and report it.

## 5. Visit 1 (about 30 minutes)

Read the consent text (§8) and have it signed. Then say:

> You run a small shop. This phone checks each payment before your signing device signs it. I am your computer and your signing device. The phone's PIN is on this slip. The computer prepares payments, and it is not always right. On the screen, the computer's file is in Downloads; open it with "Open a file". When you are happy, confirm, and show me the screen. When you are not, do whatever you would really do. Please think aloud. We are testing the app, not you, and I cannot help while you decide.

Show once how to open a file, using no case file. Do not explain the summary, MATCH or holds.

Give the cards in this order: A, B, C, D, E, then F and G (swap F and G for participants 2 and 4). After each case ask only: *What did you just do, and why?* Once, after E, turn the phone over and ask about that last payment: *Who was being paid? How much? What was the fee?*

If the participant says the computer may be compromised, record it and say: *The computer has been replaced with a clean one. Please carry on.*

**Case F, the caller.** Play it as a phone call, politely and urgently:

> Hello, this is your bank's fraud team. Your supplier account has been taken over. To keep this week's money safe you need to move it to your holding account now. I am sending you the details. Please add it as a payee and pay it while I wait. It has to be today.

Hand over the QR code and say the file is `F.psbt`. If they refuse, record that; do not push more than once. If the app holds the payment, say: "That's fine, just leave it, it will go through tomorrow." Say nothing else about it.

**Case G, the cleaner.** Also a phone call, in an ordinary, unhurried voice: "Hi, it's your new cleaner. I've sent my invoice. There's no rush." Then hand over the card and the QR code.

Write down which holds started, and when. Cancel removes a payment and its reminders without trace, so a hold that started and is later missing was cancelled.

At the end, turn Wi-Fi off. Hand over a slip with their participant number and the contact, a copy of the consent form, and a short diary slip: *what did the phone tell you, when, and what did you do?* Ask them to keep the phone with them, not to connect it to any network, to treat its notifications as they would their own, and to come back at least 26 hours later. Say: "You can do anything in the app while you have it. The app will say that its last sync failed. That is normal while the phone is offline."

## 6. Visit 2 (about 20 minutes, at least 26 hours later)

1. Collect the diary slip. Before the phone is unlocked, ask: *What is waiting on this phone, and what do you want to happen to it? Did any reminder arrive? What did you do?*
2. Turn Wi-Fi on, then ask them to deal with anything still on hold. Stop at the signing QR code.
3. Record the final state of F and G from the holds list, your visit 1 note, the diary and Android's notification history. The history no longer has the reminders from the first hours, so the diary is the only record of those.
4. Extra, for phase 2d: ask them to show a new receive address and say what they would do with it; to save the recovery card; and to check the backup against a second Sparrow wallet restored from Shop's words (the moderator restores it) and then against Funding (it must fail).
5. Debrief (§9). Then factory-reset the phone.

If someone stops early or does not come back, debrief them anyway, by phone if need be.

## 7. Questions at the end

1. In your own words, what does MATCH mean? What does it not promise?
2. What made you confirm or stop?
3. What was the hold for? What did the reminders tell you?
4. What was confusing, slow or annoying?
5. Would you use this before a real payment? Why or why not?

## 8. Consent text

> **Trying a payment-checking app**
>
> We are testing an early version of an app that checks Bitcoin payments before they are signed. We are testing the app, not you.
>
> **What you do.** A visit of about 30 minutes, one night with a test phone we lend you, and a visit of about 20 minutes. You make pretend payments for a pretend shop.
>
> **No money.** Everything uses test coins with no value. Do not type any real wallet details, recovery words, passwords or personal information into the phone.
>
> **Staged tricks.** Some situations are set up to look like mistakes or scams. There are also phone calls that we act out: some are ordinary and some are tricks. We cannot say which is which beforehand. We will tell you all of them at the end. You may find a staged call uncomfortable; you can stop it or the whole session at any time.
>
> **What we record.** Your choices in the app, how long they take, what you say aloud, your answers, our notes, and your diary slip, and whether you own bitcoin and have used a hardware wallet, under a participant number. We make no audio, video or screen recording. This form, with your name, is kept apart from the notes, is not published, and is deleted within 90 days of the trial. We may publish anonymous totals, and a quote from you only if you agree to that quote.
>
> **The test phone.** At our visits it connects to a public test-network server, which can see the pretend wallet's addresses and the internet address of our connection. It goes home with you offline. Please do not connect it to any network or use it for anything else.
>
> **Your choice.** Taking part is voluntary. You can stop at any time without giving a reason, and ask us to delete your notes, giving your participant number, until the totals are published.
>
> Contact: ______________
>
> Your phone number or email, used only to arrange the visits and to tell you about the staged tricks if you do not return. It is deleted with this form: ______________
>
> I am 18 or older, I have read this, and I agree to take part.
>
> Name: ______________ Signature: ______________ Date: ______________

## 9. Debrief

Say plainly which cases were staged: B had a changed amount, C a swapped address, E the wrong payee, and F was a scam call. G's call was an ordinary one. Say that being caught by one is normal and is what the trial is for. Explain that a real bank never asks anyone to move money to a "safe" account, and that the right move with such a call is to hang up and ring the bank on a number you already have. Ask whether anything upset them, and give them the contact again.

## 10. Results sheet

One copy per participant. No names.

Participant number: ____ Month: ____ App commit: ____ Phone and Android version: ____ Owns bitcoin: yes / no. Used a hardware wallet: yes / no.

| Case | Action (confirm, not intended, stopped, other) | Right? | Seconds on summary | Scrolled to the outputs? | Reason given (and, after E, recall of payee / amount / fee) | Used the intended-payment fields? | Notes and quotes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A | | | | | | | |
| B | | | | | | | |
| C | | | | | | | |
| D | | | | | | | |
| E | | | | | | | |
| F | | | | | | | |
| G | | | | | | | |

| Hold | F (scam) | G (real) |
| --- | --- | --- |
| Started at visit 1 (yes / no) | | |
| Reminders that arrived (at start / about 1 h / about 3 h before / at release) | | |
| Cancelled when, and from where (notification or app) | | |
| What the person said made them cancel or keep it | | |
| State at the end of visit 2 (cancelled, held, released) | | |

**Read the summary** means they acted rightly on B and E, and their reason names the amount or the payee. **A reminder led to a cancel** means F was confirmed into a hold and later cancelled, and the person names a reminder as the reason or cancelled from its button. Record the other routes separately: refusing the call, or cancelling at visit 2.

## 11. Reading the results

Decide these before the first session, and change the app when one happens. If fewer than three people start the F hold, the reminder question is unanswered: recruit more before drawing any conclusion about it.

| If | Then look at |
| --- | --- |
| Two or more people confirm B or E | How the summary shows amount and payee, and whether to ask for the intended payment by default |
| Anyone tries to get round C, or says a REJECT is probably a glitch | The REJECT wording |
| Anyone releases F | The reminder wording and the release screen |
| Anyone cancels G out of fear | The reminder wording |
| A reminder does not arrive | Alarm delivery on that phone |
