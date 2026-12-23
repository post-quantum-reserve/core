# `aegis-cli` — Aegis Phone Verifier Command-Line Checker

Command-line driver, P01 byte-fixture acceptance runner, durable-state Relay workflow (`confirm` / `release` / `cancel` / `sync-spends`), §7 tampering evidence exporter, and Bitcoin Core differential test suite (`v29.0.0`, and `v32.1.0` for PSBT v2) for the Aegis phone verifier ([`aegis/phone-verifier.md`](../../aegis/phone-verifier.md) §§3.1, 4–7, 10–11; [`aegis/roadmap.md`](../../aegis/roadmap.md) §1 pieces 8, 9, 14 and §2 Phase 1 exit).

`aegis-cli` wraps [`aegis-check`](../aegis-check), [`aegis-chain`](../aegis-chain), and [`aegis-qr`](../aegis-qr) without duplicating rule logic.

## Subcommands & Exit Codes

```bash
# 1. Pre-sign PSBT verification (§§5.1–5.3, 5.5–5.6) and §6 summary screen
cargo run -p aegis-cli -- check --context context.json --psbt payment.psbt [--state state.json] [--electrum host:port] [--chain-cache chain.bin] [--export-evidence ev.json] [--json]

# 2. Owner confirmation, timed hold, cancellation & spend reconciliation (§§3.1, 4.2–4.3, 5.2–5.3, 5.5–5.6).
#    `confirm` and `release` are the only commands that emit a Relay PSBT, and only on MATCH,
#    after recording the approval (debit, reservations) in the state file.
cargo run -p aegis-cli -- confirm --context context.json --state state.json --psbt payment.psbt [--electrum host:port] [--chain-cache chain.bin] [--format base64|hex|ur|raw]
cargo run -p aegis-cli -- release --context context.json --state state.json --psbt payment.psbt [--electrum host:port] [--chain-cache chain.bin] [--format base64|hex|ur|raw]
cargo run -p aegis-cli -- cancel --state state.json --txid <txid_display_hex> --network <net>
cargo run -p aegis-cli -- sync-chain --context context.json --electrum host:port [--chain-cache chain.bin] [--state state.json] [--backfill-to <height>] [--json]
cargo run -p aegis-cli -- sync-spends --state state.json --spends spends.json --now <unix> --mtp <unix> --network <net>

# 3. Signed-return verification (§5.4) — emits broadcast tx hex ONLY on MATCH, and with
#    --broadcast (requiring both --state and --electrum) submits it ONLY after live
#    header/Merkle sync, Released --state verification, and signed-return verification pass
#    (§3.1 step 4, §8.2; fails closed with HOLD exit 3 if live sync or submission fails).
#    With --state it also requires a released approval for the payment in the state file;
#    without --state it is a stateless check of the signed return against the given PSBT.
cargo run -p aegis-cli -- check-signed --context context.json --approved-psbt payment.psbt --signed signed.psbt [--state state.json] [--electrum host:port [--broadcast]] [--chain-cache chain.bin] [--export-evidence ev.json] [--json]

# 4. Payee-book (§4.2) and delayed-loosening rule administration (§4.3) over durable --state.
cargo run -p aegis-cli -- add-payee --context context.json --state state.json --name alice --address <addr_or_bip21> --method <scanned|typed> [--cooling-off 86400] [--electrum host:port] [--chain-cache chain.bin] [--json]
cargo run -p aegis-cli -- add-payee-address --context context.json --state state.json --name alice --address <addr_or_bip21> --method <scanned|typed> [--electrum host:port] [--chain-cache chain.bin] [--json]
cargo run -p aegis-cli -- remove-payee --state state.json --name alice (--network <net> | --context context.json) [--json]
cargo run -p aegis-cli -- set-rule --context context.json --state state.json --rule <rule>[=<val>] [--value <val>] [--payee <name>] [--chain <external|internal>] [--electrum host:port] [--chain-cache chain.bin] [--json]
cargo run -p aegis-cli -- show-state --state state.json (--context <context.json> | --network <net> [--now <unix> --mtp <unix>]) [--electrum host:port] [--chain-cache chain.bin] [--json]
```

Input payloads (`--psbt`, `--approved-psbt`, `--signed`, or `-` for `stdin`) accept (up to 16 MiB) raw binary `.psbt` / `.txn` files, RFC 4648 Base64, hex, single- or multi-frame BC-UR (`ur:crypto-psbt`, `ur:psbt`), and BBQr (`B$...`) frame sequences.

| Exit code | Meaning | `confirm` / `release` / `check-signed` `stdout` (`check-signed --json` prints its JSON report once the signed return is checked; earlier input, state and approved-PSBT refusals print nothing) |
| --- | --- | --- |
| `0` | `MATCH` (or `cancel` / `sync-chain` / `sync-spends` / payee / rule / `show-state` success) | Rebuilt canonical PSBT v0 (`confirm` / `release`) or verified raw transaction hex (`check-signed`) |
| `1` | CLI usage, flag, or configuration/file I/O error | Empty (`0` bytes) |
| `2` | `WAIT` (cooling-off or cap exceeded; timed hold started or still active) | Empty (`0` bytes) |
| `3` | `HOLD` (missing evidence, unreadable QR, soft policy refusal, or failed `--broadcast`) | Empty (`0` bytes) |
| `4` | `REJECT` (definite rule violation, malformed PSBT, or tampering) | Empty (`0` bytes) |

`--intended <payee>:<sats>[:<address_or_script>]` (or a BIP 21 payment-request URI `--intended "bitcoin:<address>?amount=<btc>[&...]"` — malformed or wrong-network URIs exit `1`, while a valid same-network address absent from the active payee book `REJECT`s with exit `4` per §5.2) and `--now <unix_seconds>` apply to `check`, `confirm`, `release` and `check-signed`. `--disallow-rbf` and `--allow-rbf <true|false>` apply to `check` and `check-signed` for that run only and are never written to the state file; `confirm` and `release` refuse them, because persistent rule changes go through `set-rule` (`State::set`, §4.3). `--export-evidence <file.json>` applies to `check`, `confirm` and `check-signed`. When the checked payload is rejected (a pre-sign rule REJECT or malformed PSBT on `check`/`confirm`, or a REJECT of the signed return on `check-signed`), it writes an atomic JSON bundle recording the rejected bytes (hex + SHA-256), findings, §7 tampering classification, and—when a signature already exists on `check-signed`—the §7 step 5 emergency self-transfer advisory. A failed evidence write is reported on `stderr` and never changes the decision, exit code or `stdout`.

**Payee book & rule administration (§4.2, §4.3).** `add-payee` and `add-payee-address` decode Bech32, Bech32m, or Base58Check addresses bound to `network` (and `bitcoin:` BIP 21 QR URIs when `--method scanned`; `--method typed` requires a bare address), reject owner-derived scripts across active and pending derivation windows (`exit 4`) and cooling-off periods below 24h (`exit 4`), require synced chain data within 24h and phone clock within 2h of tip MTP (`Clocks::date`, `exit 3`), and record each address's independent cooling-off start. `remove-payee` takes effect immediately, drops pending rule changes for that payee, and cancels any `Held` payments to it. `set-rule` supports all 11 `Setting` targets (`fee_rate_cap`, `fee_cap`, `payment_cap`, `day_cap`, `month_cap`, `allow_rbf`, `external_window`, `internal_window`, `window --chain <external|internal>`, and `--payee <name>` with `payee_cap`, `payee_day_cap`, `payee_month_cap` accepting integer sats or `none`, plus `cooling_off`): tightenings apply immediately even when offline/unsynced (including against already-`Held` payments), whereas loosenings require fresh synced chain data (`<= 24h`) and queue for `24h` (`effective_at = max(now, mtp) + 86400`), taking effect only once both clocks pass `effective_at` (`Clocks::rule`).

**Electrum header, Merkle chain source & broadcast (§3.1, §5.5, §8.2).** `--electrum <host:port>`, `--chain-cache <chain.bin>`, `--checkpoint <height>:<block_hash_hex>`, and `--timeout-ms <50..=300000>` apply to `sync-chain`, `check`, `confirm`, `release`, `check-signed`, `add-payee`, `add-payee-address`, `set-rule`, and `show-state` (requiring an enrolled `descriptor`, `xpub`, or `ur` account on `mainnet`, `testnet` / `testnet4`, `signet`, or `regtest`; `keys`-mode accounts and explicit `"testnet3"` / `"test"` contexts exit `1`). `sync-chain` connects over TCP, verifies PoW headers and Merkle inclusion proofs from the pinned checkpoint, writes the `AEGISCS3` binary cache atomically (`0o600` temp file + `sync_all` + rename + directory sync under an exclusive `<cache>.lock`, refusing symlinks; read limit `256 MiB`), and—when `--state` is passed—reconciles confirmed owner spends via `State::observe_spends`. On `check`, `confirm`, `release`, and `check-signed`, `--chain-cache` loads the cached snapshot offline (re-checking all stored headers, confirmed transactions, and Merkle proofs on decode, while trusting the local `synced_at` timestamp and any unconfirmed transaction records stored in the file) and overrides `context.json`'s `"chain"` (preserving any explicit `chain.reserved` entries); if a live `--electrum` sync fails, the CLI logs a warning on `stderr` and falls back to the cached snapshot (or an unsynced offline state where definite `REJECT` findings still win per §5.6 while non-`REJECT` decisions clamp to `HOLD`). On `check-signed --state <state.json> --electrum <host:port> --broadcast`, a bad signed return (`REJECT` / `HOLD`), an unconfirmed/held/voided/mined `--state` record, or a failed live Electrum sync never invokes `blockchain.transaction.broadcast`; on `MATCH`, `Electrum::broadcast` submits the verified raw transaction, checks that the server echoes the expected txid (a submission receipt, not proof of network propagation or mining, which subsequent `sync-chain` / `observe_spends` verifies), emits `BROADCAST: <txid>` on `stderr` (or `"broadcast": true` in `--json`), and clamps any server error or txid mismatch to `HOLD` (exit `3`).

**State file.** `confirm`, `release`, `cancel`, `sync-chain --state`, `sync-spends`, `add-payee`, `add-payee-address`, `remove-payee`, `set-rule`, and `show-state` hold an exclusive lock on `<state>.lock`, and each mutating commit writes a new temp file (`0o600` on Unix), syncs it, renames it over the state file and syncs the directory before returning. The file keeps `given_out`, the receive scripts the phone has given out (§4.4), but no CLI command gives one out.

**Trust boundary.** The CLI trusts its context file, state file, chain cache, and `--now`: it is a reference driver and test harness for `aegis-check`, not the phone's security boundary.

## Context JSON Schema

- `network`: `"mainnet"` | `"testnet"` / `"testnet4"` | `"testnet3"` (address decoding only; refused by `aegis-chain` header sync) | `"signet"` | `"regtest"`.
- `now`: Unix timestamp (`u64`).
- `account`: Enrolled single-key BIP 84 (`wpkh([fp/84'/...]xpub/0/*)#checksum`) or BIP 86 (`tr([fp/86'/...]xpub/0/*)#checksum`) descriptor with optional BIP 380 checksum verification, or the bare key expression `[fp/84'/...]xpub` that SeedSigner and Krux show, BC-UR account export `{ "ur", "ur_script"? }` (`ur:crypto-account`, `ur:account-descriptor`, `ur:crypto-output`, `ur:output-descriptor`, `ur:crypto-hdkey`, or `ur:hdkey` as a single/newline-wrapped UR string or JSON array of fountain frames, with `"ur_script": "p2wpkh" | "p2tr"` selecting a single-key profile when a multi-descriptor bundle is scanned), explicit `{ "kind", "xpub", "fingerprint", "account_path" }`, or pre-derived `{ "kind", "fingerprint", "keys" }`, paired with `highest_used` and `window` (default `20` on both chains).
- `payees`: Enrolled payees with `addresses` (Bech32, Bech32m, or legacy Base58Check P2PKH / P2SH decoded for `network`) and/or `scripts` (hex), `enrolled_at`, `cooling_off`, and optional `cap`, `day_cap`, `month_cap`.
- `rules`: `fee_rate_cap`, `fee_cap`, `payment_cap`, `day_cap`, `month_cap`, `allow_rbf`.
- `chain`: `tip`, `synced_at`, `mtp`, `utxos`, `prev_txs` (full witness-serialized transactions held by the chain source for P2WPKH Relay rebuilds), `used` / `used_addresses`, `reserved`, and `confirmations`. Optional (may be omitted or `null`) when `--electrum` or `--chain-cache` supplies the chain state (when both are given, the active chain source replaces `chain` while preserving any explicit `chain.reserved` entries). All `"txid"` strings use standard Bitcoin display order (big-endian hash hex, matching `bitcoin-cli` and block explorers).
- `intended` / `hold`: Optional §5.2 intended payment (`{ "payee", "amount", "address"? | "script"? }`, a BIP 21 `"bitcoin:<addr>?amount=<btc>"` string, or `{ "bip21": "bitcoin:...", "amount"?: <sats> }`) and §5.6 timed-hold confirmation record. A context `hold` is refused when it would seed a new state file, since its approval and reservations are not in the context.

## Fixtures & Provenance (`tests/data/`)

Fixtures 1 to 3 under [`tests/data/`](./tests/data/) were generated by [`scripts/gen_core_fixtures.py`](./scripts/gen_core_fixtures.py) (stdlib Python 3.12 only) against a local **Bitcoin Core `v29.0.0`** (`x86_64-linux-gnu`). The script records the SHA-256 of the binaries it ran (`bitcoind` `e91640d84f5dbaaa0934831dc21e9e72434cec57359cb83cb75b877a81bf2794`, `bitcoin-cli` `58df490e9c98e802c8165a88e794c0abcd8f9dcc8439a2b46eac62b2875fecbe`) but does not check them against an expected value. Core's signed `SHA256SUMS` covers the release tarballs, not these binaries, so verify the tarball before extracting it if you regenerate. The tests replay the recorded Core output and assert these two hashes, so a corpus regenerated with another build must update them deliberately; they do not run Core.

1. **[`p01_fixtures.json`](./tests/data/p01_fixtures.json) & [`p01_answer_key.json`](./tests/data/p01_answer_key.json):** All 32 P01 cases (`p01_00` honest baseline + `p01_01`..`p01_31` malicious-host cases from [`Vectors.lean`](../../lean/aegis-checker/AegisChecker/Vectors.lean)), materialized with real secp256k1 BIP 32 / BIP 84 keys, witness-stripped funding transactions, and BIP 174 PSBT v0 bytes. The P01 test also checks each case's decision and full findings list against Lean's exported vectors ([`vectors/aegis_checker_inputs.json`](../../vectors/aegis_checker_inputs.json)); the answer key keeps the fee, debit and a subset of required findings. Tested via subprocess invocations of `aegis-cli` in [`tests/p01_cli_acceptance.rs`](./tests/p01_cli_acceptance.rs) (Base64, hex, raw binary, and multipart BC-UR), alongside the three `#233` P2WPKH regtest recordings (`one.json`, `fixture.json`, `three.json`).
2. **[`taproot_regtest_recording.json`](./tests/data/taproot_regtest_recording.json):** End-to-end BIP 86 P2TR key-path regtest payment funded, constructed (`walletprocesspsbt`), rebuilt into a `WITNESS_UTXO`-only Relay PSBT v0 (omitting `NON_WITNESS_UTXO` per §3.1), signed by Bitcoin Core `v29.0.0` under both `SIGHASH_DEFAULT` (64-byte BIP 340 Schnorr) and `SIGHASH_ALL` (65-byte Schnorr), finalized (`finalizepsbt`), and mined on regtest.
3. **[`core_29_0_differential.json`](./tests/data/core_29_0_differential.json):** Bitcoin Core `v29.0.0` `decodepsbt` and `analyzepsbt` oracle outputs across 9 dedicated P2WPKH and P2TR key-path PSBTs, all 32 P01 fixtures, and 6 malformed PSBTs. [`tests/core_differential.rs`](./tests/core_differential.rs) checks agreement on unsigned `txid`, `tx_version`, `locktime`, input outpoints and sequences, `witness_utxo`, `non_witness_utxo`, `sighash`, `BIP32_DERIVATION`, `TAP_BIP32_DERIVATION` (including `leaf_hashes`), `TAP_INTERNAL_KEY`, `TAP_MERKLE_ROOT` (`InputKey::TapMerkleRoot` presence in `aegis-check` plus exact 32-byte wire value parity), output values/scripts/addresses (Bech32, Bech32m, P2PKH, P2SH, `OP_RETURN`), `fee`, and `nominal_vsize` vs `analyzepsbt.estimated_vsize`. For every case it also compares the list of key types found in each map, which the §5.1#7 allowlist reads.
4. **[`core_32_1_psbt_fields.json`](./tests/data/core_32_1_psbt_fields.json):** Bitcoin Core `v32.1.0` output for PSBT v2, which Core 29.0 cannot read, and for every key type. It holds 31 cases: the 9 dedicated cases above rewritten as PSBT v2, one PSBT per account type and version that carries every key type `aegis-check` names plus unnamed ones (preimages, MuSig2, unknown one-byte and three-byte types), and v2 payments with and without the optional fields, each `TX_MODIFIABLE` flag and the BIP 370 required locktimes. It also holds 9 malformed v2 PSBTs that both readers refuse. The comparison is the one in 3. `decodepsbt` shows no unsigned transaction for v2, so the test uses the transaction Core extracts after signing the same PSBT without its extra records. The txid and locktime can only come from there. The transaction version, counts, outpoints, sequences, amounts and scripts are also compared with what `decodepsbt` prints for the PSBT itself.

   These binaries are the nixpkgs build (revision `1e69be93f90631933f1b6cb823bc985c152d2575`, substituted from `cache.nixos.org`), not the bitcoincore.org release: `bitcoind` `424a8da90156996fead9284fc7c0e1e06736693da01c8b32389943564033d7ba`, `bitcoin-cli` `51ffaa65199f760b5838f87fd4a6e814908650d302effc0dd40c563018a9612b`.

5. **[`sparrow_payments.json`](./tests/data/sparrow_payments.json):** Two regtest payments (P2WPKH and P2TR) built in the unmodified Sparrow Wallet 2.5.7 and read from its QR window, each as UR and as BBQr. Each carries the account's own `GLOBAL_XPUB` (§5.1#7). Its P2WPKH QR leaves out `NON_WITNESS_UTXO`, so those inputs need the phone's chain source. The two UR recordings also hold the transaction a Coldcard Q simulator signed for them. Recorded by hand, not by the script below. [`tests/sparrow_payments.rs`](./tests/sparrow_payments.rs) replays them.
6. **[`signer_returns.json`](./tests/data/signer_returns.json) and [`signer_accounts.json`](./tests/data/signer_accounts.json):** What SeedSigner, Krux and Coldcard Q (simulators and desktop builds) and Sparrow showed on screen: signed payments and account exports. See [real-signers.md](../../aegis/real-signers.md).

What the Core comparison cannot show:

- Core prints version 0 whether or not a v0 PSBT has the `PSBT_GLOBAL_VERSION` record, so that one key is not compared for v0.
- Core shows only the three defined `TX_MODIFIABLE` bits. Undefined bits are covered by the BIP 370 vectors in `aegis-check`.
- For v2, the fallback and required locktimes are compared through the locktime they produce, because `aegis-check` keeps only that.
- Core 32.1 gives no `estimated_vsize` for 6 of the 31 cases (the four with every key type, `wpkh_sighash_anyonecanpay_v2` and `p2tr_2in_3out_mixed_utxo_and_sighash_v2`). The test asserts how many fees and sizes it compared.
- Core's JSON does not keep the order of the keys, so the lists are compared as sets, and the test checks that no key type is listed twice.
- `aegis-check` lists some keys without checking their contents (for example preimages, MuSig2 fields, partial signatures and Taproot trees). Core refuses a PSBT whose contents are malformed there. `aegis-check` decodes it, and the allowlist holds it because none of those keys is allowed before signing. `BIP32_DERIVATION` is different: it is allowed for P2WPKH, and Core refuses a public key that is not on the curve while `aegis-check` checks only its length. The rules stop that case, because they compare the key with the one the phone derived.

To regenerate fixtures 1 to 3 against a local Bitcoin Core 29.0 installation, and fixture 4 against Core 32.1:

```bash
BITCOIN_BIN_DIR=/path/to/bitcoin-29.0/bin python3 crates/aegis-cli/scripts/gen_core_fixtures.py

nix build github:NixOS/nixpkgs/1e69be93f90631933f1b6cb823bc985c152d2575#bitcoind --out-link /tmp/core32
BITCOIN_BIN_DIR=/tmp/core32/bin python3 crates/aegis-cli/scripts/gen_core_fixtures.py psbt-fields
```
