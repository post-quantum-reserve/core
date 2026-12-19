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
| [signed.rs](src/signed.rs) | The signed-transaction check of §5.4 for the Relay return. `Approved::new` records an approval (only on MATCH): the unsigned transaction, each input's funding output and the §5.2 fee cap. Its fields are private; `Approved::from_parts` rebuilds a stored record and refuses one with a scriptSig or witness, the wrong funding count, or outputs worth more than the funding. `check_signed` takes the signer's return (signed PSBT, finalized PSBT or raw transaction), finalizes an unfinalized PSBT only from exactly one `PARTIAL_SIG` or `TAP_KEY_SIG` per input, requires the witness-stripped result to equal the approved transaction byte for byte, checks every scriptSig, witness shape and signature, rechecks the fee, and on MATCH returns the bytes to broadcast. A PSBT carrying a field of the other version (BIP 370 placement) is REJECT, since it could carry a second, unread copy of the transaction. Only the returned bytes in `SignedCheck::tx` are passed on, never the signer's container. |
| [sighash.rs](src/sighash.rs) | BIP 143 and BIP 341 (key path) signature hashes, for every sighash type so the official vectors check them in full. `signed.rs` accepts only `SIGHASH_ALL`, and `SIGHASH_DEFAULT` for Taproot. |
| [tx.rs](src/tx.rs) | Strict transaction parsing, witness and non-witness serialization, and txids. |
| [bip32.rs](src/bip32.rs) | xpub parsing, BIP32 public derivation, and BIP84 (P2WPKH) and BIP86 (P2TR key-path) scripts. This builds the rules' `Account.keys`. |

The crate is `no_std` with `alloc` and forbids `unsafe`. Its dependencies are RustCrypto's `sha2`, `hmac`, `ripemd` and `k256` (with its `ecdsa` and `schnorr` features, which add `ecdsa`, `signature` and `rfc6979`), all MIT or Apache-2.0. It does not use `rust-bitcoin` or `secp256k1`, whose CC0 licence is not in [deny.toml](../../deny.toml) (phone-verifier.md §12 item 6). It uses no code from trezorlib or any other copyleft source.

## Tests

| Test | What it checks | Where the expected values come from |
| --- | --- | --- |
| [lean_vectors.rs](tests/lean_vectors.rs) | All 174 Lean vectors (32 P01 and 142 one-rule vectors, including the timed-hold `r_hold_*` cases). First the rules run on each decoded PSBT, and must give exactly the findings Lean's `findings` lists, in order. A third pass shifts every timestamp so `now` is `u64::MAX`. Then each vector is written as real PSBT bytes, decoded back to exactly that PSBT, and checked again. | The hand-written vectors in [Vectors.lean](../../lean/aegis-checker/AegisChecker/Vectors.lean), exported with their inputs by `lake exe export-inputs` to [aegis_checker_inputs.json](../../vectors/aegis_checker_inputs.json) and cross-checked against `aegis_checker_vectors.json`. |
| [regtest_recordings.rs](tests/regtest_recordings.rs) | The three #233 regtest recordings as PSBT v0. The honest one MATCHes. A redirected payee, a raised amount, a forged funding transaction, a far change origin, a trailing byte, a duplicate key, stale chain data and a reused change script all fail to MATCH. A tight debit cap gives WAIT, and a hold record for that exact txid releases it only once a day has passed on both the phone clock and the median time past. | Bitcoin Core 29.0: the derived scripts must equal the scripts Core funded, and the hashed txid must equal the txid Core reported. |
| [regtest_recordings.rs](tests/regtest_recordings.rs), §5.4 part | The Trezor-signed transaction of each recording MATCHes as a raw transaction, as a PSBT with `PARTIAL_SIG`s and as a finalized PSBT, and broadcasts exactly Core's bytes. Changed outputs or locktime, a scriptSig, extra or missing witness items, other sighash bytes, high S, non-DER, a flipped signature bit, an uncompressed or foreign key, swapped witnesses, two `PARTIAL_SIG`s, a `TAP_KEY_SIG` on P2WPKH, an unsigned or partly finalized PSBT and a lower fee cap all fail. PSBT v2 returns MATCH. A v2 return with `UNSIGNED_TX`, or a v0 return with `PSBT_OUT_SCRIPT`, `TX_VERSION` or `IN_SEQUENCE`, is REJECT. The fee recheck passes at cap = fee and fails at cap = fee − 1. 4,500 single-byte mutations never MATCH anything but Core's bytes. | Bitcoin Core 29.0: the wtxid of the signed transaction it mined. |
| [signed_taproot.rs](tests/signed_taproot.rs) | A two-input P2TR key-path spend, signed with BIP 341's vector key: MATCH with `SIGHASH_DEFAULT` or `SIGHASH_ALL`, raw or from `TAP_KEY_SIG`. Every other hash type, an explicit 0x00 byte, a wrong type byte, 63 bytes, an annex, a missing witness, a flipped bit, reordered inputs, a signature over another amount and a `PARTIAL_SIG` all fail. | BIP 341 key-path input 0: its tweaked private key must give the output key in its `scriptPubKey`. |
| [signed_taproot.rs](tests/signed_taproot.rs), `bip86` | A BIP86 account end to end: a PSBT spending m/86'/0'/0'/0/0 and 0/1 with change to 1/0 MATCHes, `Approved::new` records it (fee cap checked by hand), and the spend signed with the vector xprvs MATCHes raw, from `TAP_KEY_SIG` and from `FINAL_SCRIPTWITNESS`. | BIP 86 test vectors: each xprv's internal and output keys must equal the vector's and the crate's own derivation. |
| [signature_vectors.rs](tests/signature_vectors.rs) | BIP 143 digests (8 examples, all six sighash types) and their signatures, BIP 341 `sigMsg`/`sigHash` for all 7 key-path inputs and their witnesses, all 19 BIP 340 verification rows, and BIP 66 strict-DER defects. | The BIPs' own test vectors ([bip143](tests/data/bip143_vectors.txt), [bip341](tests/data/bip341_wallet_test_vectors.json), [bip340](tests/data/bip340_test_vectors.csv)), fetched from bitcoin/bips on 2026-12-17. The test asserts each file's SHA-256. |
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
4. **Signed check scope.** §5.4 step 3 (Gate mode, no approved PSBT) is not built: version 1 ships Relay only. The fee recheck (step 5) uses the cap recorded at approval, so a rule change between approval and the signer's return does not re-decide an approved payment. A finalized PSBT must still be structurally valid and follow BIP 370 field placement. Beyond that, it is checked through its `FINAL_*` fields and the transaction they build, and its other fields (leftover signatures, derivations) are ignored. `Approved::from_parts` trusts the stored record, so the store must be integrity-protected (phone-verifier.md §8.3).
5. **Account table limit.** `Enrollment::account` derives no keys when a chain's bound exceeds `MAX_ACCOUNT_KEYS` (100,000), when a window is above 1,000, or when the kind is unsupported. An empty table fails safe, because nothing is then the owner's. The limit is a policy choice that is not in the Lean rules, which take the account table as an input. A wallet past 100,000 used addresses on one chain would need it raised.
6. **No PSBT size limit.** The reader's work grows as n log n in the input size: counts are bounded by the bytes their maps need, and duplicate keys and inputs are found with ordered sets. A byte cap belongs to the transport (the QR and file layers), not the checker.
7. **Not yet built:** the summary screen (§6), state updates after an approval, a command-line front end, and differential tests against Bitcoin Core `decodepsbt` / `analyzepsbt` (§11 phase 1).
