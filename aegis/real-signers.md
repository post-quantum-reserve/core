# Aegis with real wallets and signers

Relay mode ([phone-verifier.md §3.1](phone-verifier.md#31-mode-r--relay)) run end to end on 23 December 2026 with Sparrow and three QR signers, for P2WPKH and P2TR key path. This is the software half of the "Real signers" row in the [roadmap](roadmap.md).

**These are the signers' own simulators and desktop builds, not real devices.** No camera, screen or hardware button was involved: QR text passed between the programs as images or text. The app's screens were not part of this run. The Aegis side was `aegis-cli`, which uses the same checker, Relay writer and QR reader as the app. A run with real devices is still open.

## Payments

Sparrow built each payment on regtest (three inputs, one payee, change). Aegis checked and rebuilt it, the signer signed the rebuilt PSBT, `check-signed` answered MATCH and Bitcoin Core 29.0 accepted the transaction.

| Signer | QR format, both ways | P2WPKH | P2TR key path |
| --- | --- | --- | --- |
| SeedSigner 0.8.8 | UR | Works | Works |
| Krux 26.11.0 | UR | Works | Works |
| Coldcard Q 1.5.3 (release) | BBQr in, plain hex out | Works | **Refused by the signer**: "PSBT does not contain any key path information". This firmware does not sign Taproot. |
| Coldcard Q Edge 6.6.2X (experimental firmware) | BBQr in, plain hex out | Works | Works |

- **The main question, answered:** every signer here that signs Taproot accepts the rebuilt P2TR PSBT, which carries `WITNESS_UTXO` and no `NON_WITNESS_UTXO`.
- Each signer showed the payee, the amount, the fee and the change that Aegis had approved. Krux has no regtest setting, so it showed the same scripts as testnet addresses.
- Sparrow 2.5.7 puts the account's own `GLOBAL_XPUB` in every PSBT, on which Aegis used to hold. #454 fixes that (§5.1#7).
- Sparrow's P2WPKH QR leaves out `NON_WITNESS_UTXO`. Aegis then needs the previous transactions from its own chain source, so such a payment is a HOLD until the phone has synced.

## Enrollment

What each program shows when asked for the account, and whether the app reads it.

| Program | Export | Before | Now |
| --- | --- | --- | --- |
| SeedSigner | UR `crypto-account`, seven frames | Refused: no tag 308 around the output, and the app read no UR | Read |
| SeedSigner, Krux | Bare key, `[fingerprint/path]xpub…` | Refused: no `wpkh(…)` or `tr(…)` | Read; script type from the path, which a `zpub` or `vpub` prefix must agree with |
| Sparrow | UR `crypto-output` | `aegis-cli` only | Read |
| Sparrow | Descriptor in BBQr | Refused | Read |
| Coldcard Q | Descriptor, one line | Read | Read |
| Coldcard Q | Descriptor, receive and change lines | Refused | Read |

`aegis-cli` takes a UR, a bare key or one descriptor line. BBQr and two-line exports are read by the app only.

## Recordings

All are what the programs' screens showed, with the public BIP 39 test wallet (master fingerprint 73c5da0a). They hold account keys, PSBTs and signatures of regtest payments, and no code from any of the programs, which ran as separate programs.

- [`sparrow_payments.json`](../crates/aegis-cli/tests/data/sparrow_payments.json): Sparrow's payments, as UR and BBQr.
- [`signer_returns.json`](../crates/aegis-cli/tests/data/signer_returns.json): the rebuilt PSBTs and what the signers returned.
- [`signer_accounts.json`](../crates/aegis-cli/tests/data/signer_accounts.json): the account exports.

[`sparrow_payments.rs`](../crates/aegis-cli/tests/sparrow_payments.rs), [`qr_enrollment_and_bip21.rs`](../crates/aegis-cli/tests/qr_enrollment_and_bip21.rs) and the bridge's [`app_flow.rs`](../crates/aegis-jni/tests/app_flow.rs) replay them.

## How the programs were run

- Sparrow: the unmodified Linux release, on regtest through Fulcrum 2.1.4.
- SeedSigner: unmodified code with stand-ins for the Raspberry Pi's buttons, screen driver and camera driver. Its own QR reader decoded the images.
- Krux: its own simulator, with a stand-in for the PC webcam.
- Coldcard Q: its own simulator, with scanned text put into the scanner's queue.
