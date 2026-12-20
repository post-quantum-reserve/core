# `aegis-cli` — Aegis Phone Verifier Command-Line Checker

Command-line driver, P01 byte-fixture acceptance runner, and Bitcoin Core `v29.0.0` differential test suite for the Aegis phone verifier ([`aegis/phone-verifier.md`](../../aegis/phone-verifier.md) §§3.1, 5, 6, 10–11; [`aegis/roadmap.md`](../../aegis/roadmap.md) §1 pieces 8–9 and §2 Phase 1 exit).

`aegis-cli` wraps [`aegis-check`](../aegis-check) and [`aegis-qr`](../aegis-qr) without duplicating rule logic.

## Subcommands & Exit Codes

```bash
# 1. Pre-sign PSBT verification (§§5.1–5.3, 5.5–5.6) and §6 summary screen
cargo run -p aegis-cli -- check --context context.json --psbt payment.psbt [--json]

# 2. Canonical Relay PSBT v0 rebuild (§3.1) — emits bytes ONLY on MATCH
cargo run -p aegis-cli -- relay --context context.json --psbt payment.psbt [--format base64|hex|ur|raw]

# 3. Signed-return verification (§5.4) — emits broadcast tx hex ONLY on MATCH
cargo run -p aegis-cli -- check-signed --context context.json --approved-psbt payment.psbt --signed signed.psbt
```

Input payloads (`--psbt`, `--approved-psbt`, `--signed`, or `-` for `stdin`) accept raw binary `.psbt` / `.txn` files, RFC 4648 Base64, hex, single- or multi-frame BC-UR (`ur:crypto-psbt`, `ur:psbt`), and BBQr (`B$...`) frame sequences.

| Exit code | Meaning | `relay` / `check-signed` `stdout` |
| --- | --- | --- |
| `0` | `MATCH` | Rebuilt canonical PSBT v0 (`relay`) or verified raw transaction hex (`check-signed`) |
| `1` | CLI usage, flag, or configuration/file I/O error | Empty (`0` bytes) |
| `2` | `WAIT` (cooling-off or cap exceeded; timed hold required) | Empty (`0` bytes) |
| `3` | `HOLD` (missing evidence, unreadable QR, or soft policy refusal) | Empty (`0` bytes) |
| `4` | `REJECT` (definite rule violation, malformed PSBT, or tampering) | Empty (`0` bytes) |

Common policy flags (`--intended <payee>:<sats>[:<address_or_script>]`, `--disallow-rbf`, `--allow-rbf <true|false>`, `--now <unix_seconds>`) override the JSON context for ad-hoc checks.

## Context JSON Schema

- `network`: `"mainnet"` | `"testnet"` | `"signet"` | `"regtest"`.
- `now`: Unix timestamp (`u64`).
- `account`: Enrolled single-key BIP 84 (`wpkh([fp/84'/...]xpub/0/*)#checksum`) or BIP 86 (`tr([fp/86'/...]xpub/0/*)#checksum`) descriptor with optional BIP 380 checksum verification, explicit `{ "kind", "xpub", "fingerprint", "account_path" }`, or pre-derived `{ "kind", "fingerprint", "keys" }`, paired with `highest_used` and `window` (default `20` on both chains).
- `payees`: Enrolled payees with `addresses` (Bech32, Bech32m, or legacy Base58Check P2PKH / P2SH decoded for `network`) and/or `scripts` (hex), `enrolled_at`, `cooling_off`, and optional `cap`, `day_cap`, `month_cap`.
- `rules`: `fee_rate_cap`, `fee_cap`, `payment_cap`, `day_cap`, `month_cap`, `allow_rbf`.
- `chain`: `tip`, `synced_at`, `mtp`, `utxos`, `prev_txs` (full witness-serialized transactions held by the chain source for P2WPKH Relay rebuilds), `used` / `used_addresses`, `reserved`, and `confirmations`. All `"txid"` strings use standard Bitcoin display order (big-endian hash hex, matching `bitcoin-cli` and block explorers).
- `intended` / `hold`: Optional §5.2 intended payment and §5.6 timed-hold confirmation record.

## Fixtures & Provenance (`tests/data/`)

All committed JSON fixtures under [`tests/data/`](./tests/data/) are deterministically generated and verified against official **Bitcoin Core `v29.0.0`** (`x86_64-linux-gnu`, `bitcoind` SHA-256 `e91640d84f5dbaaa0934831dc21e9e72434cec57359cb83cb75b877a81bf2794`, `bitcoin-cli` SHA-256 `58df490e9c98e802c8165a88e794c0abcd8f9dcc8439a2b46eac62b2875fecbe`) by [`scripts/gen_core_fixtures.py`](./scripts/gen_core_fixtures.py) (stdlib Python 3.12 only):

1. **[`p01_fixtures.json`](./tests/data/p01_fixtures.json) & [`p01_answer_key.json`](./tests/data/p01_answer_key.json):** All 32 P01 cases (`p01_00` honest baseline + `p01_01`..`p01_31` malicious-host cases from [`Vectors.lean`](../../lean/aegis-checker/AegisChecker/Vectors.lean)), materialized with real secp256k1 BIP 32 / BIP 84 keys, witness-stripped funding transactions, and BIP 174 PSBT v0 bytes. Tested via subprocess invocations of `aegis-cli` in [`tests/p01_cli_acceptance.rs`](./tests/p01_cli_acceptance.rs), alongside the three `#233` P2WPKH regtest recordings (`one.json`, `fixture.json`, `three.json`).
2. **[`taproot_regtest_recording.json`](./tests/data/taproot_regtest_recording.json):** End-to-end BIP 86 P2TR key-path regtest payment funded, constructed (`walletprocesspsbt`), rebuilt into a `WITNESS_UTXO`-only Relay PSBT v0 (omitting `NON_WITNESS_UTXO` per §3.1), signed by Bitcoin Core `v29.0.0` under both `SIGHASH_DEFAULT` (64-byte BIP 340 Schnorr) and `SIGHASH_ALL` (65-byte Schnorr), finalized (`finalizepsbt`), and mined on regtest.
3. **[`core_29_0_differential.json`](./tests/data/core_29_0_differential.json):** Bitcoin Core `v29.0.0` `decodepsbt` and `analyzepsbt` oracle outputs across 9 dedicated P2WPKH and P2TR key-path PSBTs, all 32 P01 fixtures, and 6 malformed PSBTs. [`tests/core_differential.rs`](./tests/core_differential.rs) checks agreement on unsigned `txid`, `tx_version`, `locktime`, input outpoints and sequences, `witness_utxo`, `non_witness_utxo`, `sighash`, `BIP32_DERIVATION`, `TAP_BIP32_DERIVATION` (including `leaf_hashes`), `TAP_INTERNAL_KEY`, `TAP_MERKLE_ROOT`, output values/scripts/addresses (Bech32, Bech32m, P2PKH, P2SH, `OP_RETURN`), `fee`, and `nominal_vsize` vs `analyzepsbt.estimated_vsize`. Because Bitcoin Core `v29.0.0` `decodepsbt` parses PSBT v0 only (`Unsupported version number` on PSBT v2), [`tests/core_differential.rs`](./tests/core_differential.rs) additionally translates every valid v0 oracle case into BIP 370 PSBT v2 bytes and asserts identical decoded fields against Core 29.0's v0 output.

To regenerate all fixtures against a local Bitcoin Core 29.0 installation:

```bash
BITCOIN_BIN_DIR=/path/to/bitcoin-29.0/bin python3 crates/aegis-cli/scripts/gen_core_fixtures.py
```
