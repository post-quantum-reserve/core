# aegis-trezor

Trezor as a signer connected to the phone ([`aegis/phone-verifier.md`](../../aegis/phone-verifier.md) §3.4): Codec v1 packets, enrollment, address checks, the Bitcoin signing exchange and the backup check, for the Safe 3, Safe 5, Model T and Model One. It was written from [`aegis/trezor/BRIEF.md`](../../aegis/trezor/BRIEF.md); [`PROVENANCE.md`](../../aegis/trezor/PROVENANCE.md) records by whom and from what.

It is `no_std` with `alloc`, forbids `unsafe`, and has no USB code, clock or randomness. It takes 64-byte packets in and gives 64-byte packets and events out.

**Tested on emulators, not on a real device.** [`aegis-trezor-emulator`](../aegis-trezor-emulator/README.md) runs it against Trezor's own Safe 3, Safe 5 and Model T emulators in CI; do not open that directory if you write this crate or the Android Trezor code. The Model One has only been tested against a software device. The tests in this crate replay the three regtest recordings of a Model T emulator (firmware 2.10.0) and use a software device written from the same brief.

## Use

```rust
let plan = Plan::new(permit, &ctx, &psbt, &account, network, &prev_txs)?;
let (mut session, packets) = Session::sign(plan);
write(packets);
loop {
    let step = session.receive(&read())?;
    write(step.send);
    for event in step.events {
        match event {
            Event::LookAtDevice(_) => tell_owner(),
            Event::Signed(tx) => return broadcast(tx),
            Event::Ended(end) => return explain(end),
            _ => {}
        }
    }
}
```

`Session::enroll`, `check_address` and `check_backup` work the same way. One session does one operation, starting with Initialize, and any refusal ends it. Start a new session to try again.

## What the caller must do

- Set a time limit on each wait for `Event::Connected`, from the start of the session and again from `Event::WaitingForDevice`, and on the wait after `Event::Stopping`. When one runs out, or the cable is unplugged, call `disconnected` and close the connection. If `Connected` never came, first ask whether the Trezor shows a countdown after a wrong PIN. If so, let it finish and try again. If not, ask the owner to unplug the Trezor, connect it again and enter its PIN.
- While waiting for `Connected`, write what a step says to send, even when it has no events: the library may send Initialize a second time. Do not restart the time limit for it.
- On a Failure with code 19, tell the owner to finish what the Trezor shows and try again. It is making a wallet backup for another program, so do not suggest unplugging it.
- On `BackupCheckMayBeOpen`, tell the owner to look at the Trezor and finish or cancel the check there if it is still open. Unplugging does not end it.
- Set no time limit on the owner.
- Show `ReadyToCompare`'s address before calling `address_on_screen`, and keep it there until the owner has answered.
- Read `End::after`. `SignatureMayExist` must never be shown as "not signed".
- Show `Device::passphrase == None` as unknown, never as "no passphrase".

## What it enforces

- **A plan needs a permit.** `Plan::new` takes the `ShowQr` that `aegis-check` makes only after a MATCH and the owner's Confirm are durably recorded, so the approval counts as exposed before the device hears of the payment. It checks the MATCH again, derives every input and change path itself, and checks each previous transaction by hash.
- **Replies depend on the plan and the request only.** Requests outside the plan, unlisted types and too many requests end the session.
- **Only checked transactions come out.** `Event::Signed` carries the bytes that passed `aegis_check::signed::check_signed`. That compares signature nonces only inside the transaction. A caller that has the account's history should also run `check_signed_with_history` on the bytes, as the app does.
- **The backup check cannot become a recovery.** The function that builds message 45 takes no arguments and has a constant body.
- **No recovery word or passphrase passes through the phone.** PIN entries are cleared after use and never printed.
