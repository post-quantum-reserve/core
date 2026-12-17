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
| [state.rs](src/state.rs) | The phone's state between checks (§4.2, §4.3, §5.2, §5.3, §5.6): the payee book with per-address cooling-off, rules whose loosenings wait 24 h, approvals keyed by unsigned txid that feed the rolling caps, change and self reservations, and the timed hold (`HoldRecord`, cancel, re-check at release). Not part of the Lean port; every transition re-runs the rules on the exact PSBT. |
| [signed.rs](src/signed.rs) | The signed-transaction check of §5.4 for the Relay return. `Approved::new` records an approval (only on MATCH): the unsigned transaction, each input's funding output and the §5.2 fee cap. `check_signed` takes the signer's return (signed PSBT, finalized PSBT or raw transaction), finalizes an unfinalized PSBT only from exactly one `PARTIAL_SIG` or `TAP_KEY_SIG` per input, requires the witness-stripped result to equal the approved transaction byte for byte, checks every scriptSig, witness shape and signature, rechecks the fee, and on MATCH returns the bytes to broadcast. |
| [sighash.rs](src/sighash.rs) | BIP 143 and BIP 341 (key path) signature hashes, for every sighash type so the official vectors check them in full. `signed.rs` accepts only `SIGHASH_ALL`, and `SIGHASH_DEFAULT` for Taproot. |
| [tx.rs](src/tx.rs) | Strict transaction parsing, witness and non-witness serialization, and txids. |
| [bip32.rs](src/bip32.rs) | xpub parsing, BIP32 public derivation, and BIP84 (P2WPKH) and BIP86 (P2TR key-path) scripts. This builds the rules' `Account.keys`. |
| [relay.rs](src/relay.rs) | The Relay PSBT (§3.1): a canonical PSBT v0 written from the matched unsigned transaction, the checked funding and the phone's own derivations. P2WPKH inputs carry the previous transaction witness-stripped as `NON_WITNESS_UTXO`; every input carries `WITNESS_UTXO`; inputs and change or self outputs carry `BIP32_DERIVATION`, or `TAP_BIP32_DERIVATION` and `TAP_INTERNAL_KEY`. Nothing else is copied. Keys are sorted, so one transaction always gives one byte string, and the result must decode back to a MATCH of the same txid before it is returned. |
| [summary.rs](src/summary.rs) | The summary screen (§6) as data: decision and findings, network, each output's role (payee name, change index, self index or unknown) with sats, BTC and the address in groups of four, the ordered inputs with verified amounts, fee in sats and sat/vB over the nominal vsize, debit, and a WAIT's release time. Unknown amounts are `None`, never zero. |
| [address.rs](src/address.rs) | Bech32 (BIP 173), Bech32m (BIP 350) and Base58Check encoding and decoding, for mainnet, testnet, signet and regtest. |

The crate is `no_std` with `alloc` and forbids `unsafe`. Its dependencies are RustCrypto's `sha2`, `hmac`, `ripemd` and `k256` (with its `ecdsa` and `schnorr` features, which add `ecdsa`, `signature` and `rfc6979`), all MIT or Apache-2.0. It does not use `rust-bitcoin` or `secp256k1`, whose CC0 licence is not in [deny.toml](../../deny.toml) (phone-verifier.md §12 item 6). It uses no code from trezorlib or any other copyleft source.

## Tests

| Test | What it checks | Where the expected values come from |
| --- | --- | --- |
| [lean_vectors.rs](tests/lean_vectors.rs) | All 134 Lean vectors (32 P01 and 102 one-rule vectors, including the timed-hold `r_hold_*` cases). First the rules run on each decoded PSBT. Then each vector is written as real PSBT bytes, decoded back to exactly that PSBT, and checked again. | The hand-written vectors in [Vectors.lean](../../lean/aegis-checker/AegisChecker/Vectors.lean), exported with their inputs by `lake exe export-inputs` to [aegis_checker_inputs.json](../../vectors/aegis_checker_inputs.json) and cross-checked against `aegis_checker_vectors.json`. |
| [regtest_recordings.rs](tests/regtest_recordings.rs) | The three #233 regtest recordings as PSBT v0. The honest one MATCHes. A redirected payee, a raised amount, a forged funding transaction, a far change origin, a trailing byte, a duplicate key, stale chain data and a reused change script all fail to MATCH. A tight debit cap gives WAIT, and a hold record for that exact txid releases it only once a day has passed on both the phone clock and the median time past. | Bitcoin Core 29.0: the derived scripts must equal the scripts Core funded, and the hashed txid must equal the txid Core reported. |
| [state.rs](tests/state.rs) | Confirm, hold, release and cancel on the honest P01 vector: debit and reservations recorded before the QR, nothing changed when the store fails, a txid counted once, reserved change refused to other transactions, a WAIT on the 30-day cap released only after 24 h on both clocks, a cap tightened during the hold blocking release, loosenings deferred a day, per-address cooling-off, enrollment refusals, payee removal cancelling holds, and 6-confirmation conflicting spends voiding approvals. | Hand-worked from the vector's amounts (debit 51,000) and caps, and from the spec's 24 h, 30 d and 6-confirmation constants, at n−1 and n. |
| [regtest_recordings.rs](tests/regtest_recordings.rs), §5.4 part | The Trezor-signed transaction of each recording MATCHes as a raw transaction, as a PSBT with `PARTIAL_SIG`s and as a finalized PSBT, and broadcasts exactly Core's bytes. Changed outputs or locktime, a scriptSig, extra or missing witness items, other sighash bytes, high S, non-DER, a flipped signature bit, an uncompressed or foreign key, swapped witnesses, two `PARTIAL_SIG`s, a `TAP_KEY_SIG` on P2WPKH, an unsigned or partly finalized PSBT and a lower fee cap all fail. 4,500 single-byte mutations never MATCH anything but Core's bytes. | Bitcoin Core 29.0: the wtxid of the signed transaction it mined. |
| [signed_taproot.rs](tests/signed_taproot.rs) | A two-input P2TR key-path spend, signed with BIP 341's vector key: MATCH with `SIGHASH_DEFAULT` or `SIGHASH_ALL`, raw or from `TAP_KEY_SIG`. Every other hash type, an explicit 0x00 byte, a wrong type byte, 63 bytes, an annex, a missing witness, a flipped bit, reordered inputs, a signature over another amount and a `PARTIAL_SIG` all fail. | BIP 341 key-path input 0: its tweaked private key must give the output key in its `scriptPubKey`. |
| [signature_vectors.rs](tests/signature_vectors.rs) | BIP 143 digests (8 examples, all six sighash types) and their signatures, BIP 341 `sigMsg`/`sigHash` for all 7 key-path inputs and their witnesses, all 19 BIP 340 verification rows, and BIP 66 strict-DER defects. | The BIPs' own test vectors ([bip143](tests/data/bip143_vectors.txt), [bip341](tests/data/bip341_wallet_test_vectors.json), [bip340](tests/data/bip340_test_vectors.csv)), fetched from bitcoin/bips on 2026-12-17; file hashes are in the test. |
| [bip_psbt_vectors.rs](tests/bip_psbt_vectors.rs) | 93 PSBT test vectors from BIP 174, 370 and 371, including BIP 370's locktime cases. | The BIPs' valid/invalid labels and expected locktimes ([data file](tests/data/bip_psbt_vectors.txt)). |
| [derivation.rs](tests/derivation.rs) | BIP32 public derivation, plus BIP84 and BIP86 account 0 addresses. | BIP 32, 84 and 86 test vectors. |
| [relay_summary.rs](tests/relay_summary.rs) | The writer reproduces BIP 174's Creator and Updater PSBTs byte for byte from scrambled fields. For a BIP 84 and a BIP 86 wallet, the Relay PSBT holds exactly the expected fields, is the same for different wallet encodings, is idempotent, and is refused for anything but MATCH or when a P2WPKH previous transaction is missing. Every Lean vector: 29 of the 30 MATCHes rebuild to a MATCH of the same txid, the one with chain-source-only P2WPKH funding is refused for want of the previous transaction, and every other vector is refused. The summary's roles, amounts, addresses, grouping, vsize, fee rate, debit, release time and unknown values. | BIP 174, 84, 86 and 173 test vectors; hand-worked sizes and amounts (in the test's comments). |
| [address.rs](tests/address.rs) | Every valid and invalid string and segwit address in BIP 173 and BIP 350, plus Base58Check and regtest prefixes. | BIP 173 and 350; the Bitcoin wiki's version-1 address example; embit 0.8.0 for the testnet and regtest strings. |
| [cross/embit_relay.py](tests/cross/embit_relay.py) | Run by hand, not in CI: embit, an unrelated PSBT library, parses each Relay PSBT, re-serializes it to the same bytes, signs every input from the abandon-about seed using only the PSBT's derivations, and every signature verifies against the funding the PSBT carries. | embit 0.8.0. |
| [decoder.rs](tests/decoder.rs) | Specific structural defects. Also 20,000 single-byte mutations of a real PSBT: the reader never panics, and the txid of anything that still decodes is the hash of what it decoded. | Hand-built bytes. |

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
3. **Vector drift.** Neither `aegis_checker_inputs.json` nor `aegis_checker_vectors.json` is diffed against Lean in CI yet. That needs a step in `ci-gates.yml`, which is a G1 change. Until then, regenerate both after editing `Vectors.lean`.
4. **State is not modelled in Lean.** [state.rs](src/state.rs) has tests only. It calls the ported rules for every decision and reads their classification through `rules::tally`, so it never decides on its own, but its bookkeeping (what is reserved, counted, voided or held) has no Lean counterpart yet.
5. **Self-only transfers** record their debit as the rules compute it (the fee), so later rolling caps count that fee. §5.2 exempts self-only transfers from debit caps; counting the fee errs toward refusing.
6. **Signed check scope.** §5.4 step 3 (Gate mode, no approved PSBT) is not built: version 1 ships Relay only. The fee recheck (step 5) uses the cap recorded at approval, so a rule change between approval and the signer's return does not re-decide an approved payment. A finalized PSBT is checked only through the transaction it finalizes to; its other fields are ignored.
7. **Relay inputs.** Taproot inputs carry `WITNESS_UTXO` only, since a BIP 341 signature commits to every input's amount and script and the account has one script type. A P2WPKH input needs the full previous transaction, from the wallet's PSBT or the phone's chain source; without it the phone shows no QR, even when the checker matched on chain-source funding.
8. **Not yet built:** a command-line front end, and differential tests against Bitcoin Core `decodepsbt` / `analyzepsbt` (§11 phase 1).
