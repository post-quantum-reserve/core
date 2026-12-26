# The promise machine

It tests promises 1 to 10 of [promises.md](../../../promises.md) over long random histories: payments, payees, limits, restarts, failed saves, moved clocks, older files and a lying server, all in one history. After every step, and after every call to the app that changes something, it compares the app with its own model of what the owner did, written from the promises.

**What is real:** the app's `Aegis.kt`, `Vault.kt`, `ChainSync.kt`, `ElectrumLink.kt`, `SealedFile.kt` and `Native.kt`, the Rust library behind them, and the connection to the server. Only the one line that reads the clock is replaced.

**What stands in:** the phone's storage and Keystore (`Phone.kt`, `AndroidStorage.kt`, `AndroidSystem.kt`), where every step can fail, or the process can die or lose power. `World.kt` holds the blocks, the signer and the server. `Coins.kt` holds its own keys, addresses, signatures and transactions, so an expected value never comes from the code under test.

## Running it

[run.sh](../run.sh) builds and runs it, in CI too, with the same 120 histories every time. Afterwards, `machine.sh` runs it by itself:

```bash
promises/machine.sh breaks         # the known breaks
promises/machine.sh run 1000 300   # 300 other histories, about 2 to 3 seconds each
promises/machine.sh show 1012      # one history, step by step
```

When a history breaks a promise, the machine leaves out steps for as long as the same promise still breaks, and prints what remains.

## Known breaks

`Breaks.kt` holds each known break as one short history that **must still break**, with the promise and the reason it names. So CI stays green while a break is open, and turns red as soon as it is fixed, or when the history breaks for another reason. The random histories keep out of the way of the open breaks, so whatever they find is new.

**Whoever fixes a break** puts `null` in place of its reason in `Breaks.kt`, and takes its text out of the table in promises.md. The entry stays, and from then on its history must keep every promise. The random histories also go there again, but they seldom hit just those steps, so without the entry the break could come back unseen.

An entry is a debt, not an excuse: add one only for a break that is reported in an issue or in the pull request that adds it.

## What it does not cover

- The screens, notifications, reminders and reports. For promise 6 it compares only the summary's data, before a screen draws it.
- `MainActivity.kt`. The machine repeats the order of its calls (sync, check, unlock, act) by hand.
- Taproot accounts: the account here is a P2WPKH one, on regtest.
- The Trezor path, promise 11, a real phone, a real Keystore and the fingerprint prompt.
- Moving coins, payment requests, reorganisations of the chain, files of an older app version and server data padded to the size limit (#695).
- The check that the newest block is recent. It is off on regtest.
- A Keystore that fails to read in random histories. `KEYLOST` in `Breaks.kt` has it. One such failure can also freeze the app until its owner recovers it.
- Blocks from the future in random histories. They need real proof of work outside regtest. `Breaks.kt` has them.
- A history that keeps every promise proves nothing about the others.
