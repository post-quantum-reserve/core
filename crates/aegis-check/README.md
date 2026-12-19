# aegis-check

Reference checker for the Aegis phone verifier ([aegis/phone-verifier.md](../../aegis/phone-verifier.md)), work-plan phase 1 (§11). It reads PSBT bytes, derives the owner's scripts from the enrolled xpub, and applies the checker rules of [lean/aegis-checker](../../lean/aegis-checker/README.md) to return MATCH, WAIT, HOLD or REJECT with its findings.

```sh
cargo test -p aegis-check
```

## Modules

| Module | Contents |
| --- | --- |
| [rules.rs](src/rules.rs) | A function-by-function port of `Aegis.Checker.check` from [RulesSpec.lean](../../lean/aegis-checker/AegisChecker/RulesSpec.lean). Same names in `snake_case`, same order. The Lean file is the specification. |
| [psbt.rs](src/psbt.rs) | PSBT v0 (BIP 174) and v2 (BIP 370) reader, with the BIP 371 Taproot fields. It returns `Malformed` (REJECT) or `Unsupported` (HOLD), or the decoded PSBT with txids it hashed itself. |
| [tx.rs](src/tx.rs) | Strict transaction parsing, non-witness serialization and txids. |
| [state.rs](src/state.rs) | The phone's state between checks (§4.2, §4.3, §5.2, §5.3, §5.6): the payee book with per-address cooling-off, rules whose loosenings wait 24 h, approvals keyed by unsigned txid that feed the rolling caps, change and self reservations, and the timed hold (`HoldRecord`, cancel, re-check at release). Not part of the Lean port; every path that records an approval or shows the QR re-runs the rules on the exact PSBT (cancel, payee removal and re-confirming a held txid do not need to). |
| [bip32.rs](src/bip32.rs) | xpub parsing, BIP32 public derivation, and BIP84 (P2WPKH) and BIP86 (P2TR key-path) scripts. This builds the rules' `Account.keys`. |

The crate is `no_std` with `alloc` and forbids `unsafe`. Its dependencies are RustCrypto's `sha2`, `hmac`, `ripemd` and `k256`, all MIT or Apache-2.0. It does not use `rust-bitcoin` or `secp256k1`, whose CC0 licence is not in [deny.toml](../../deny.toml) (phone-verifier.md §12 item 6). It uses no code from trezorlib or any other copyleft source.

## Tests

| Test | What it checks | Where the expected values come from |
| --- | --- | --- |
| [lean_vectors.rs](tests/lean_vectors.rs) | All 174 Lean vectors (32 P01 and 142 one-rule vectors, including the timed-hold `r_hold_*` cases). First the rules run on each decoded PSBT, and must give exactly the findings Lean's `findings` lists, in order. A third pass shifts every timestamp so `now` is `u64::MAX`. Then each vector is written as real PSBT bytes, decoded back to exactly that PSBT, and checked again. | The hand-written vectors in [Vectors.lean](../../lean/aegis-checker/AegisChecker/Vectors.lean), exported with their inputs by `lake exe export-inputs` to [aegis_checker_inputs.json](../../vectors/aegis_checker_inputs.json) and cross-checked against `aegis_checker_vectors.json`. |
| [regtest_recordings.rs](tests/regtest_recordings.rs) | The three #233 regtest recordings as PSBT v0. The honest one MATCHes. A redirected payee, a raised amount, a forged funding transaction, a far change origin, a trailing byte, a duplicate key, stale chain data and a reused change script all fail to MATCH. A tight debit cap gives WAIT, and a hold record for that exact txid releases it only once a day has passed on both the phone clock and the median time past. | Bitcoin Core 29.0: the derived scripts must equal the scripts Core funded, and the hashed txid must equal the txid Core reported. |
| [state.rs](tests/state.rs) | Confirm, hold, release and cancel on the honest P01 vector (27 tests): debit and reservations recorded before the QR, nothing changed when the store fails (every transition), a txid counted once, reserved change refused to other transactions, a WAIT on the 30-day cap released only after 24 h on both clocks, a cap tightened during the hold blocking release, loosenings deferred a day, per-address cooling-off, enrollment refusals, payee removal cancelling holds, 6-confirmation conflicting spends voiding approvals, a voided or mined txid never shown again (also after its record is forgotten), a mined held payment staying counted, its own confirmation winning over a conflicting report in either order, an approval reused only for the same funded amounts (`Error::Changed`), reservations taken from the state alone, owner scripts refused within the state's windows, and an owner-only transfer recording no debit (§5.2 exempts it from the debit caps). | Hand-worked from the vector's amounts (debit 51,000) and caps, and from the spec's 24 h, 30 d and 6-confirmation constants, at n−1 and n. |
| [taproot_end_to_end.rs](tests/taproot_end_to_end.rs) | A BIP 86 account end to end: derived tweaked scripts on funding and change, untweaked 32-byte keys in the BIP 371 fields, written as PSBT bytes. The honest PSBT MATCHes. The tweaked key in place of the internal key, or change outside the window, gives REJECT. | BIP 86 test-vector account. |
| [bip_psbt_vectors.rs](tests/bip_psbt_vectors.rs) | 93 PSBT test vectors from BIP 174, 370 and 371, including BIP 370's locktime cases. | The BIPs' valid/invalid labels and expected locktimes ([data file](tests/data/bip_psbt_vectors.txt)). |
| [derivation.rs](tests/derivation.rs) | BIP32 public derivation, plus BIP84 and BIP86 account 0 addresses. | BIP 32, 84 and 86 test vectors. |
| [decoder.rs](tests/decoder.rs) | Specific structural defects. Also 20,000 single-byte mutations of a real PSBT: the reader never panics, and the txid of anything that still decodes is the hash of what it decoded. Also hostile-size inputs: v2 map counts bounded by the bytes their required fields need, 100,000 keys in one map, and a negative `WITNESS_UTXO` amount. 24,000 inputs and the account-table limit are in lean_vectors.rs and derivation.rs. | Hand-built bytes. |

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
4. **State is not modelled in Lean.** [state.rs](src/state.rs) has tests only. It calls the ported rules for every decision and reads their classification through `rules::tally`, so it never decides on its own, but its bookkeeping (what is reserved, counted, voided or held) has no Lean counterpart yet.
5. **Account table limit.** `Enrollment::account` derives no keys when a chain's bound exceeds `MAX_ACCOUNT_KEYS` (100,000), when a window is above 1,000, or when the kind is unsupported. An empty table fails safe, because nothing is then the owner's. The limit is a policy choice that is not in the Lean rules, which take the account table as an input. A wallet past 100,000 used addresses on one chain would need it raised.
6. **No PSBT size limit.** The reader's work grows as n log n in the input size: counts are bounded by the bytes their maps need, and duplicate keys and inputs are found with ordered sets. A byte cap belongs to the transport (the QR and file layers), not the checker.
7. **Clocks.** A hold starts at the later of the phone clock and the synced tip's median time past, so a phone clock running behind cannot shorten it. Payee enrollment has no chain state and dates an address by the phone clock alone. At release, the rules still require the cooling-off end to pass on both the phone clock and the MTP.
8. **Not yet built:** the signed-transaction check (§5.4), the summary screen (§6), a command-line front end, and differential tests against Bitcoin Core `decodepsbt` / `analyzepsbt` (§11 phase 1).
