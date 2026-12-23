# aegis-trezor-emulator

> **Do not open this directory if you write `crates/aegis-trezor` or the Android Trezor code.** It is not clean-room work (see [Provenance](#provenance)). Everything those sessions need is in [the brief](../../aegis/trezor/BRIEF.md); if something is missing there, ask for the brief to be amended.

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
- **Stopping a payment** at every prompt, by the owner, by the phone, and by an app that dies. After each stop, the next payment is completed.
- **An app that dies while sending.** The device then ignores everything until it is plugged in again, as the brief says.
- **PIN**: a locked device, a wrong PIN, a cancelled PIN entry, and a device plugged in while locked.
- **Passphrase** typed on the device: the right one, and a wrong one, which is caught before SignTx.
- **Backup check**: a match (also locked, and with a passphrase wallet), a valid backup of another seed, one wrong word, a cancel on either side, an app that dies among the words, and devices whose backup is missing, unfinished or was never made.

## What it cannot show

- An emulator is not a Trezor. There is no USB, no secure chip and no real button here.
- The funding transactions are made up, so no node has accepted these payments. The device checks funding only against the previous transactions it is given.
- "Unfinished backup" is skipped on firmware that LoadDevice cannot put in that state. The log says so.

## What it showed

What the app must do about the device's behaviour is in [the brief](../../aegis/trezor/BRIEF.md): §2 for a Trezor plugged in while locked, §5 for one that locks later, §6 for an address on two pages, §8 for a backup check left open. The tests here show the closed ports of an emulator started while locked, the page split, and that an open check makes the device refuse the next one, also after unplugging, while payments still work.

**One gap found.** If the app dies while the owner is entering the words of a backup check, the device answers the next Initialize with Failure code 4 and sends no Features. A second Initialize works. The brief (§5) expects Features after the first, so `aegis-trezor` drops the Failure and waits until the app's time limit runs out. No signature is at risk, and trying again works. The fix belongs in the brief first, then in `aegis-trezor`. The case "backup check that the phone leaves" asserts the device's side of this with a raw Initialize.

## Running it

```sh
bash crates/aegis-trezor-emulator/ci.sh T3B1 2.13.2
```

That installs packages, so use a disposable x86-64 Ubuntu 26.04 machine. It downloads the emulator from Trezor, checks it against [`emulators.sha256`](emulators.sha256) and starts it as a separate program. The pins were taken from the first download on 23 December 2026; Trezor publishes no checksums for these files that we know of. The Model T 2.10.0 file matched the pin this repository already had.

Emulators are GPL programs. Never commit, link or redistribute one, and never load real recovery words: this program knows only published test words.

To add a version, add its pin and its line in the workflow.

## Provenance

Written on 23 December 2026 by Claude Code (Claude Opus 5.6) from the brief and from the emulators' behaviour. **This is not clean-room work.** Before writing it, the author read parts of Trezor's Python client, `trezorlib` 0.20.2 (LGPL-3.0): `debuglink.py`, `_internal/emulator.py`, and in `messages.py` the ButtonRequest codes and the tables of the messages used here. These things come from there:

- Message 24 (LockDevice).
- Field 2 of DebugLinkDecision, where 0 turns the page.
- Which value field 3 of DebugLinkGetState needs, by firmware version.
- The environment variables `TREZOR_DISABLE_ANIMATION` and `TREZOR_DISABLE_FADE`.
- The six ButtonRequest codes in `cases.rs` and `emulator.rs`: 3, 10, 12, 13, 19 and 20. They were read there first, and the emulators then sent them as expected.
- When to turn a page and when to confirm (`Owner::act`). It follows `DebugUI._paginate_and_confirm`: turn all counted pages, then on the Safe 5 confirm a `PromptScreen` and swipe a `SwipeContent`.
- Asking for the screen again after 5 seconds (`Emulator::screen`). It follows a comment and a time limit in `DebugLink._decision`, which say that a reply can get lost at the end of a workflow.

No passage was copied. Because of that reading, **its author must not change `crates/aegis-trezor`**, and product code must not copy from this program. [PROVENANCE.md](../../aegis/trezor/PROVENANCE.md) has the rule. The maintainer's licence determination for this program is in [DETERMINATION.md](DETERMINATION.md).
