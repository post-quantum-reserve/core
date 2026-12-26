# Continuon Aegis privacy policy

**Draft, not published.** Written from the code on `main` at `7e05eee`, with the exposed-keys record added at `fc8caa9`. Before a store release: fill in the bracketed fields, have it checked against the released build (see "Before publishing" at the end) and get legal advice where needed.

Effective date: [date]. Publisher: [legal name]. Contact: [email address].

## Summary

Aegis checks a Bitcoin payment on your phone before you sign it. It has no account, no advertising, no analytics and no crash reporting, and the publisher runs no server that receives your data. The app connects only to the Electrum server that you choose.

Aegis never asks for your recovery words or private keys, and it cannot spend your coins.

## What the app keeps on your phone

| Data | Why |
| --- | --- |
| Your account's public descriptor (extended public key, key fingerprint and path) | To recognise your own inputs, change and addresses |
| Payee names and addresses, and your limits | To check who is paid and how much |
| Approved, held and recent payments, including the unsigned or prepared transaction | Holds, limits, reminders and release |
| How long the phone has been running in total since Aegis was set up on it, and how much of that had passed at each payee, payment and limit change (a length of time, not when the phone was on) | So that no wait or limit ends early when the phone clock is wrong |
| Receive addresses shown to you, a record of which of your addresses already have a public key that others have seen, the last backup check result, and two numbers from each signature that passed the check (its public nonce and the hash it signed) | To avoid offering an address twice, to warn you about exposed keys, to show you these results, and to notice a signer that repeats a nonce |
| Blockchain data for your addresses, the random name the phone gives itself at each start and how long ago that start was when the last sync began, and your server settings | To check payments |
| Warning records of refused payments (below) | To show you what was refused, and to share a report of it if you choose |

The app encrypts these files with keys held in Android's Keystore.

**Warning records.** When a payment is rejected as possible tampering, or you tap "Not what I intended", the app saves a record with the time, the reason, the transaction and the on-screen summary. They hold the full payment file with its addresses, amounts and public keys, and usually the report of the refusal in both forms. The longer form holds your account's public descriptor, whose extended public key reveals all your addresses, all your payees with their names, addresses and limits, and your rules. A record of a rejected signer reply also holds the signed transaction. They are not sent anywhere unless you share a report. **Refused payments** on the home screen lists them. The app has no button to delete them; uninstalling the app or clearing its data removes them. Records made by a test build before this version are not encrypted by the app.

## What leaves your phone

**Your Electrum server.** To check payments the app asks the server about your wallet's addresses (as script hashes) and the related transactions. The server operator can learn which addresses belong together, their balances and history, your IP address and when you use the app. The app tells the server that it is Aegis's chain client (`aegis-chain`). A public server is run by someone else under their own policy. A `tcp://` server connection is not encrypted, so others on the network can also see these requests; the app warns you before using one. You can use your own server, and a VPN or Tor app.

If you tap **Send it through** your server, the app sends it that signed payment, and the server sees that it came from your phone. The app sends only payments you created in it.

**What you choose to move.** A QR code shown on screen, **Copy** to the clipboard (an address or a signed transaction), **Share** (a signed transaction), saving the recovery card to a file, and sharing or saving a report of a refused payment all hand that data to whatever you give it to. Other apps may be able to read the clipboard. The recovery card holds your network, account type, derivation path, key fingerprint and first receive address. A report holds the refused payment with its addresses and amounts, and why it was refused. If you add your account details, it also holds your account's public descriptor, your payees and your limits. The app shows you the whole report first. Files you save stay after you uninstall the app.

## Permissions

| Permission | Use |
| --- | --- |
| Camera | Scanning QR codes. Images are processed on the phone and are not saved or sent. |
| Internet | Connecting to your Electrum server |
| Biometrics or screen lock | Approving changes. Android does the check; the app never receives your fingerprint, face or PIN. |
| Notifications | Reminders for held payments. They show the payee name, address and amount; Android hides the content on a locked screen according to your settings. Android can also copy them to a paired watch, and apps you have given notification access can read them. |
| Run at startup | Restoring reminders after a restart |
| Hide overlay windows | Hiding what other apps draw on top of Aegis (Android 12 and later). It gives Aegis no access to those apps. |

Files you open (a payment file, or a test-network chain file) are read only when you pick them.

## Backup, retention and deletion

The app turns off Android cloud backup and device transfer for its data. Cancelling a held payment removes its record. An approved payment is kept until the chain shows it confirmed or replaced; its details are then dropped once it is about 30 days old, keeping the transaction id. One that never reaches the chain is kept. Receive addresses you were shown, the record of exposed addresses and the numbers from checked signatures are kept for as long as the app is installed, even if you add a different account. Uninstalling the app, or clearing its data in Android settings, deletes its data and keys from the phone. The publisher holds no copy, so there is nothing to request from us, and nothing we can recover for you. Data already seen by your Electrum server is governed by its operator.

## Others

The app store you install from may collect its own information, such as installs and device crash data, under its own policy.

The app is not directed at children. If this policy changes, the new version will be published at [URL] with a new date.

## Before publishing

Not part of the policy. Check these against the release build:

- [ ] Publisher, contact, date and URL filled in.
- [ ] Warning records: the text above matches the app. The app encrypts them. Better, it can delete them too.
- [ ] The retention sentences and the list of stored data still match the code.
- [ ] Add Trezor over USB if it ships, and check the text on payments created on the phone and on the refusal report.
- [ ] Permissions match the release manifest, including anything a library adds.
- [ ] The store's data safety form says the same as this policy, including whether connecting to the user's chosen server counts as sharing.
