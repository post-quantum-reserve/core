# aegis-check

Reference checker for the Aegis phone verifier ([aegis/phone-verifier.md](../../aegis/phone-verifier.md)), work-plan phase 1 (§11). It reads PSBT bytes, derives the owner's scripts from the enrolled xpub, and applies the checker rules of [lean/aegis-checker](../../lean/aegis-checker/README.md) to return MATCH, WAIT, HOLD or REJECT with its findings.

```sh
cargo test -p aegis-check
```

## Modules

| Module | Contents |
| --- | --- |
| [rules.rs](src/rules.rs) | A function-by-function port of `Aegis.Checker.check` from [RulesSpec.lean](../../lean/aegis-checker/AegisChecker/RulesSpec.lean). Same names in `snake_case`, same order. The Lean file is the specification. Four public helpers are not in Lean: `owner_keys` is `locate` as a map built once, `output_roles` and `input_funding` expose `classify` and `funding` for the summary and the Relay rebuild, and `release_time` (§5.6) computes the release time the summary shows, tested only in `relay_summary.rs`. |
| [psbt.rs](src/psbt.rs) | PSBT v0 (BIP 174) and v2 (BIP 370) reader, with the BIP 371 Taproot fields. It returns `Malformed` (REJECT) or `Unsupported` (HOLD), or the decoded PSBT with txids it hashed itself. |
| [tx.rs](src/tx.rs) | Strict transaction parsing, non-witness serialization and txids. |
| [bip32.rs](src/bip32.rs) | xpub parsing, BIP32 public derivation, and BIP84 (P2WPKH) and BIP86 (P2TR key-path) scripts. This builds the rules' `Account.keys`. |
| [relay.rs](src/relay.rs) | The Relay PSBT (§3.1): a canonical PSBT v0 written from the matched unsigned transaction, the checked funding and the phone's own derivations. P2WPKH inputs carry the previous transaction witness-stripped as `NON_WITNESS_UTXO`; every input carries `WITNESS_UTXO`; inputs and change or self outputs carry `BIP32_DERIVATION`, or `TAP_BIP32_DERIVATION` and `TAP_INTERNAL_KEY`. Nothing else is copied. Keys are sorted, so one transaction always gives one byte string, and the result must decode back to a MATCH of the same txid before it is returned. |
| [summary.rs](src/summary.rs) | The summary screen (§6) as data: decision and findings, network, each output's role (payee name, change index, self index or unknown) with sats, BTC and the address in groups of four, the ordered inputs with their amounts and whether each is verified or a Taproot `WITNESS_UTXO` claim, fee in sats and sat/vB over the nominal vsize, debit, and a WAIT's release time. Unknown amounts are `None`, never zero, and so is any input whose funding a finding disputes or that rests on a Taproot claim in a non-Taproot account. |
| [address.rs](src/address.rs) | Bech32 (BIP 173) and Bech32m (BIP 350) encoding and decoding, and Base58Check encoding, for mainnet, testnet, signet and regtest. |

The crate is `no_std` with `alloc` and forbids `unsafe`. Its dependencies are RustCrypto's `sha2`, `hmac`, `ripemd` and `k256`, all MIT or Apache-2.0. It does not use `rust-bitcoin` or `secp256k1`, whose CC0 licence is not in [deny.toml](../../deny.toml) (phone-verifier.md §12 item 6). It uses no code from trezorlib or any other copyleft source.

## Tests

| Test | What it checks | Where the expected values come from |
| --- | --- | --- |
| [lean_vectors.rs](tests/lean_vectors.rs) | All 174 Lean vectors (32 P01 and 142 one-rule vectors, including the timed-hold `r_hold_*` cases). First the rules run on each decoded PSBT, and must give exactly the findings Lean's `findings` lists, in order. A third pass shifts every timestamp so `now` is `u64::MAX`. Then each vector is written as real PSBT bytes, decoded back to exactly that PSBT, and checked again. | The hand-written vectors in [Vectors.lean](../../lean/aegis-checker/AegisChecker/Vectors.lean), exported with their inputs by `lake exe export-inputs` to [aegis_checker_inputs.json](../../vectors/aegis_checker_inputs.json) and cross-checked against `aegis_checker_vectors.json`. |
| [regtest_recordings.rs](tests/regtest_recordings.rs) | The three #233 regtest recordings as PSBT v0. The honest one MATCHes. A redirected payee, a raised amount, a forged funding transaction, a far change origin, a trailing byte, a duplicate key, stale chain data and a reused change script all fail to MATCH. A tight debit cap gives WAIT, and a hold record for that exact txid releases it only once a day has passed on both the phone clock and the median time past. | Bitcoin Core 29.0: the derived scripts must equal the scripts Core funded, and the hashed txid must equal the txid Core reported. |
| [taproot_end_to_end.rs](tests/taproot_end_to_end.rs) | A BIP 86 account end to end: derived tweaked scripts on funding and change, untweaked 32-byte keys in the BIP 371 fields, written as PSBT bytes. The honest PSBT MATCHes. The tweaked key in place of the internal key, or change outside the window, gives REJECT. | BIP 86 test-vector account. |
| [bip_psbt_vectors.rs](tests/bip_psbt_vectors.rs) | 93 PSBT test vectors from BIP 174, 370 and 371, including BIP 370's locktime cases. | The BIPs' valid/invalid labels and expected locktimes ([data file](tests/data/bip_psbt_vectors.txt)). |
| [derivation.rs](tests/derivation.rs) | BIP32 public derivation, plus BIP84 and BIP86 account 0 addresses. | BIP 32, 84 and 86 test vectors. |
| [relay_summary.rs](tests/relay_summary.rs) | The writer reproduces BIP 174's Creator and Updater PSBTs byte for byte from scrambled fields. For a BIP 84 and a BIP 86 wallet, the Relay PSBT holds exactly the expected fields, is the same for different wallet encodings, is idempotent, and is refused for anything but MATCH or when a P2WPKH previous transaction is missing. Every Lean vector: 44 of the 45 MATCHes rebuild to a MATCH of the same txid, the one with chain-source-only P2WPKH funding is refused for want of the previous transaction, and every other vector is refused. The summary's roles, amounts, addresses, grouping, vsize, fee rate, debit, release time and unknown values. | BIP 174, 84, 86 and 173 test vectors; hand-worked sizes and amounts (in the test's comments). |
| [address.rs](tests/address.rs) | Every valid and invalid string and segwit address in BIP 173 and BIP 350, plus Base58Check and regtest prefixes. | BIP 173 and 350; the Bitcoin wiki's version-1 address example; embit 0.8.0 for the testnet and regtest strings. |
| [cross/embit_relay.py](tests/cross/embit_relay.py) | Run by hand, not in CI: embit, an unrelated PSBT library, parses each Relay PSBT, re-serializes it to the same bytes, signs every input from the abandon-about seed using only the PSBT's derivations, and every signature verifies against the funding the PSBT carries. | embit 0.8.0. |
| [decoder.rs](tests/decoder.rs) | Specific structural defects. Also 20,000 single-byte mutations of a real PSBT: the reader never panics, and the txid of anything that still decodes is the hash of what it decoded. Also hostile-size inputs: v2 map counts bounded by the bytes their required fields need, 100,000 keys (proprietary, and distinct unknown types) in one map, and a negative `WITNESS_UTXO` amount. 24,000 inputs, 30,000 self outputs, a 100,000-key account with 20,000 owner outputs, and the account-table limit are in lean_vectors.rs and derivation.rs. | Hand-built bytes. |

### How a Lean vector becomes PSBT bytes

The Lean vectors use toy txids (`n` followed by 31 zero bytes) that no transaction hashes to. [tests/support/mod.rs](tests/support/mod.rs) substitutes real values per vector:

- each `NON_WITNESS_UTXO` becomes a real funding transaction, and its toy txid becomes that transaction's hash;
- the PSBT's own toy txid becomes the hash of the unsigned transaction;
- any other toy txid becomes an unrelated SHA-256.

Keys are written as given: the Taproot fixtures already use BIP 86 paths and 32-byte x-only keys. The map is injective within a vector, so every equality the rules test is preserved. The test requires the reader to return exactly the substituted PSBT, and requires the vector's own decision and findings.

Three adjustments:

- Some vectors set a field without listing its key, for example `sighash := some 1` without `.sighashType`. Bytes cannot carry a value without its key, so the decoded key list includes it. Every such key is allowlisted, so no decision changes.
- `r_psbt_v1` is a PSBT version the reader cannot parse. At byte level it is `Unsupported`, which is HOLD, the vector's decision. The Lean finding `unsupportedPsbtVersion` has no byte-level counterpart.
- `r_taproot_internal_key_compressed` puts a 33-byte key in `TAP_INTERNAL_KEY`, which BIP 371 forbids. At byte level it is `Malformed`, which is REJECT, the vector's decision. Lean reports it as `inputDerivationMismatch`.

## Open points

1. **BIP 370 field placement.** A v0 PSBT that carries a v2-only field, or a v2 PSBT that carries `UNSIGNED_TX`, is invalid under BIP 370. The reader still decodes these and lists the key. The rules' allowlist then makes them HOLD, which is what `r_v0_unsigned_and_v2_key` requires. Making them `Malformed` (REJECT) instead would need that vector changed. Either way they never MATCH, and `bip_psbt_vectors.rs` pins the 13 cases.
2. **Key validity.** Public keys in PSBT fields are checked for length only. The rules compare them byte for byte with the phone's own derivation, so a key that is not a curve point can never match an owner key.
3. **Vector drift.** Neither `aegis_checker_inputs.json` nor `aegis_checker_vectors.json` is diffed against Lean in CI yet. That needs a step in `ci-gates.yml`, which is a G1 change tracked in #262 (covering both files). Until then, regenerate both after editing `Vectors.lean`.
4. **Account table limit.** `Enrollment::account` derives no keys when a chain's bound exceeds `MAX_ACCOUNT_KEYS` (100,000), when a window is above 1,000, or when the kind is unsupported. An empty table fails safe, because nothing is then the owner's. The limit is a policy choice that is not in the Lean rules, which take the account table as an input. A wallet past 100,000 used addresses on one chain would need it raised.
5. **No PSBT size limit.** The reader's and the rules' work grows as n log n in the input size: counts are bounded by the bytes their maps need, duplicate keys, key lists and inputs are deduplicated with ordered sets, and the rules look up owner keys and used, reserved and spent scripts in ordered maps built once per check. (Lookups in the phone's own UTXO and confirmation lists remain linear in those lists, which the chain source sizes, not the PSBT.) A byte cap belongs to the transport (the QR and file layers), not the checker.
6. **Relay inputs.** Taproot inputs carry `WITNESS_UTXO` only, since a BIP 341 signature commits to every input's amount and script and the account has one script type. A P2WPKH input needs the full previous transaction, from the wallet's PSBT or the phone's chain source; without it the phone shows no QR, even when the checker matched on chain-source funding.
7. **Not yet built:** Base58Check decoding (for typing a legacy payee address, §4.2), the signed-transaction check (§5.4), state updates after an approval, a command-line front end, and differential tests against Bitcoin Core `decodepsbt` / `analyzepsbt` (§11 phase 1).
