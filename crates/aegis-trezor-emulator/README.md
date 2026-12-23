# aegis-trezor-emulator

A test program, never shipped. It runs [`aegis-trezor`](../aegis-trezor/README.md) against Trezor's own emulators: a small loop stands in for the phone app, and a scripted owner reads the emulator's screen and presses its buttons. It is the emulator part of [the brief's §9](../../aegis/trezor/BRIEF.md#9-tests).

CI runs it in [`aegis-trezor-emulator.yml`](../../.github/workflows/aegis-trezor-emulator.yml), on the newest published emulator of each model and on the oldest one we found that `aegis-trezor` accepts:

| Model | Emulators |
| --- | --- |
| Safe 3 (`T3B1`) | 2.13.2, 2.8.3 |
| Safe 3 (`T2B1`) | 2.13.2, 2.6.3 |
| Safe 5 (`T3T1`) | 2.13.2, 2.7.2 |
| Model T (`T2T1`) | 2.13.2, 2.6.3 |

The Model One is not covered yet: it takes its PIN on the phone and describes its screen differently.

## What it checks

- **Enrollment and address checks**, P2WPKH and P2TR. The addresses and fingerprints were computed with embit 0.8.0 from published test words, and must also be on the device's screen.
- **Payments**, P2WPKH and P2TR: with change, without change, and to the owner's own receive address. The device shows the right payee and amount and does not show the change. The transaction that comes back is the approved one, with signatures that `aegis-check` accepts.
- **Stopping a payment** at every prompt, by the owner, by the phone, and by an app that dies. The next payment works each time.
- **An app that dies while sending.** The device then ignores everything until it is plugged in again, as the brief says.
- **PIN**: a locked device, a wrong PIN, a cancelled PIN entry, and a device plugged in while locked.
- **Passphrase** typed on the device: the right one, and a wrong one, which is caught before SignTx.
- **Backup check**: a match (also locked, and with a passphrase wallet), a valid backup of another seed, one wrong word, a cancel on either side, an interrupted check, and devices whose backup is missing, unfinished or was never made.

## What it cannot show

- An emulator is not a Trezor. There is no USB, no secure chip and no real button here.
- The funding transactions are made up, so no node has accepted these payments. The device checks funding only against the previous transactions it is given.
- "Unfinished backup" is skipped on firmware that LoadDevice cannot put in that state. The log says so.

## Behaviour the app must expect

Seen on every emulator above, except the last point:

- **Plugged in while locked, it is not there yet.** The emulator runs, but its ports stay closed until the PIN is entered on its own screen. The test shows only the closed ports: it cannot enter the PIN in that state, and there is no USB here. On a phone, expect no device to be attached yet, so the app should ask the owner to unlock the Trezor. A Trezor that locks later stays reachable and asks for its PIN when needed.
- **An interrupted backup check stays open on the device**, also after the phone sent Cancel. Another check is refused as `Busy` until the owner ends it there. Payments still work meanwhile.
- **A P2TR address can take two pages.** Firmware 2.13.2 on the Safe 3 shows most of it, then `...`, and the rest on the next page. The phone should tell the owner to compare both pages.

## Running it

```sh
bash crates/aegis-trezor-emulator/ci.sh T3B1 2.13.2
```

That installs packages, so use a disposable x86-64 Ubuntu 26.04 machine. It downloads the emulator from Trezor, checks it against [`emulators.sha256`](emulators.sha256) and starts it as a separate program. The pins were taken from the first download on 23 December 2026; Trezor publishes no checksums for these files that we know of. The Model T 2.10.0 file matched the pin this repository already had.

Emulators are GPL programs. Never commit, link or redistribute one, and never load real recovery words: this program knows only published test words.

To add a version, add its pin and its line in the workflow.

## Provenance

Written on 23 December 2026 by Claude Code (Claude Opus 5.6) from the brief and from the emulators' behaviour. The author also read parts of Trezor's Python client (`trezorlib` 0.20.2, LGPL-3.0: `debuglink.py`, `_internal/emulator.py` and field tables in `messages.py`) for interface facts the brief lacks: message 24 (LockDevice), field 2 of DebugLinkDecision (0 turns the page), field 3 of DebugLinkGetState by firmware version, the two animation variables, and that the Safe 5 is paged by swiping. No text was copied. Because of that reading, **its author must not change `crates/aegis-trezor`**, and product code must not copy from this program. [PROVENANCE.md](../../aegis/trezor/PROVENANCE.md) has the rule.
