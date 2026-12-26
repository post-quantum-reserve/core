# aegis-report

Shareable JSON report builder for refused payments in the Aegis phone verifier ([`aegis/phone-verifier.md`](../../aegis/phone-verifier.md) §7.1).

`aegis-report` is `no_std` with `alloc`, forbids `unsafe`, writes no files and draws no screens. It constructs every report field-by-field from a fixed allowlist of [`aegis-check`](../aegis-check/README.md) outputs (`summary::summarize`, `rules::located_findings`, `rules::input_funding`, `rules::payee_totals`, `rules::cooling_off_ends` and `signed::unsigned_tx` before signing; `signed::Approved`, `rules::output_roles` and `SignedFinding`s after signing), never by copying a PSBT and removing fields or serializing `Summary` whole.

## Build at refusal and store

The caller must build the report at the refusal, from the same `Context` that produced the refusal, and store the resulting JSON text for later export (§7). Rebuilding later against a newer `Context` can give different output classes (for example, an approved change output becomes `"unknown"` once its script appears in `chain.used`) or return `Err(ReportError::NotRefused)` once a cooling-off period, timed hold or rolling cap window has passed.

## Report forms

`ReportScope` selects between the two §7.1 forms without a boolean flag:

- **`ReportScope::Default`** — omits extended public keys, public keys, BIP 32 derivation paths, master fingerprints, payee names and labels. The address of the intended payee is `null` unless the payment pays it. Findings raised for one output (including `payee_cooling_off`) name only that `"output"`; findings raised for a payee entry or the whole payment report `"payee": "a payee"` with `"payee_outputs"` (the 0-based indices of the payment's payee outputs); findings on rules that compare keys, paths, fingerprints or payee names (`input_derivation_mismatch`, `output_derivation_mismatch`, `output_claims_owner`, `unintended_payee`, `key_not_compressed`, `key_mismatch`) name the rule, the input or output index and the `"fields"` that differed without their values.
- **`ReportScope::WithAccountDetails { account_descriptor }`** — adds the account descriptor, owner input and output derivation chains and indices, policy rules, address windows, each chain's `highest_used` index, the synced tip's median time past (`mtp`), payee names with their addresses and limits, and the expected and actual values of those sensitive rules for a full command-line recheck.

Signatures, scriptSigs, witnesses and signed transactions are excluded from **both** forms. `build_signed_report` accepts only `&Approved` and `&[SignedFinding]`, never the signer's returned bytes.

## JSON field list (`format_version` 1)

All monetary amounts are integers in satoshis, timestamps are Unix seconds, and transaction/block hashes are lowercase display (byte-reversed) hex. The same input always produces identical UTF-8 bytes.

### Top-level fields (both forms)

| Field | Type | Description |
| --- | --- | --- |
| `format` | string | Always `"aegis-refusal-report"` |
| `format_version` | integer | Always `1` |
| `notice` | string | `"This report is a record made by the phone's owner. It does not prove that a payment was checked."` |
| `app_version` | string | Caller-supplied app version |
| `network` | string | `"mainnet"`, `"testnet"`, `"signet"` or `"regtest"` |
| `date` | integer | Caller-supplied Unix timestamp (seconds) |
| `stage` | string | `"pre_sign"` or `"signed_return"` |
| `decision` | string | `"REJECT"`, `"HOLD"` or `"WAIT"` (`MATCH` returns `Err(ReportError::NotRefused)`) |
| `findings` | array | Ordered failed rules (`rule`, `severity`, `tampering`, plus target `input`/`outpoint`, `output`, or `payee`/`payee_outputs`, and `fields` or `expected`/`actual`). `tampering` is false for a change address that another payment approved on the phone has used since (§5.3), and the payment, day and month caps do not count that change as leaving the wallet. A `payee_outputs` list holds at most 256 indices, followed by `payee_outputs_omitted` |
| `findings_omitted` | integer | Findings left out of `findings` (it lists at most `MAX_LISTED` = 256, always with the first finding of every failed rule) |
| `txid` | string | Display txid of `unsigned_tx` |
| `unsigned_tx` | string | Non-witness hex serialization of the unsigned transaction |
| `inputs` | array | Ordered inputs: `index`, `txid`, `vout`, `amount` (integer sats or `null`), `script` (hex or `null`), `verified` (`true` only when hash-checked or confirmed by the phone's chain source; `false` for unverified `WITNESS_UTXO` claims or missing funding) |
| `outputs` | array | Ordered outputs: `index`, `amount` (integer sats), `address` (encoded address or `null` for `OP_RETURN`/non-standard), `script` (hex), `class` (`"payee"`, `"change"`, `"self"` or `"unknown"`) |
| `inputs_omitted`, `outputs_omitted` | integer | Inputs and outputs left out of `inputs` and `outputs` (each lists at most 256, always with those a listed finding names; `unsigned_tx` still holds them all) |
| `chain_tip` | object | `height` (integer), `hash` (display hex), `time` (Unix seconds) |

### Additional fields in `ReportScope::WithAccountDetails`

| Location | Field | Type | Description |
| --- | --- | --- | --- |
| `inputs[i]` | `derivation` | object or `null` | `{"chain": "external" \| "internal", "index": n}` for owner inputs within the window, else `null` |
| `outputs[i]` | `payee` | string or `null` | Enrolled payee name for `"payee"` outputs, else `null` |
| `outputs[i]` | `derivation` | object or `null` | `{"chain": "external" \| "internal", "index": n}` for owner outputs within the window, else `null` |
| `findings[i]` | `expected`, `actual` | value | Added on key, path, fingerprint and payee-name mismatch rules |
| top-level | `account_descriptor` | string | Caller-supplied enrolled account output descriptor |
| top-level | `rules` | object | `fee_rate_cap`, `fee_cap`, `payment_cap`, `day_cap`, `month_cap`, `allow_rbf` |
| top-level | `window` | object | `external` and `internal` address window sizes |
| top-level | `highest_used` | object | Highest used index (`integer` or `null`) on each chain (`external`, `internal`) |
| top-level | `mtp` | integer | Median time past (Unix seconds) of the synced tip |
| top-level | `payees` | array | Enrolled payees: `name`, `addresses`, `enrolled_at`, `cooling_off`, `cap`, `day_cap`, `month_cap` |

## Tests and expected value sources

| File | Coverage and value provenance |
| --- | --- |
| `tests/expected_reports.rs` | Whole-file comparisons against hand-written JSON fixtures in `tests/data/` (`unknown_output.json`, `fee_over_cap.json`, `payee_cap.json`, `payee_cap_with_account.json`, `missing_funding.json`, `refused_signer.json`), exact positions/expected/actual values worked out by hand for all 45 `Finding` and 19 `SignedFinding` variants, duplicate-script/outpoint/shared-name disambiguation probes, Taproot `WITNESS_UTXO` verification flags and `NotRefused` rejections. Keys and addresses come from published BIP 84, BIP 86 and BIP 173 test vectors; the chain tip comes from Bitcoin mainnet block 413,567; transaction bytes, SHA-256d txids and BIP 141 nominal `vsize` / fee caps come from hand arithmetic and Python `hashlib.sha256`. |
| `tests/leak_check.rs` | Plants recognisable extended public keys, compressed and uncompressed public keys, master fingerprints, BIP 32 derivation paths, payee names, labels, DER signatures, scriptSigs and witness stacks (using BIP 84 and BIP 32 vector 2 P2WPKH keys, including owner derivation data on a payee output), verifying zero leakage in the default report and zero signature/witness leakage in either report form. |
| `tests/work_and_size.rs` | `work_harness::assert_near_linear` checks on both `build_psbt_report` and `build_signed_report` for many cooling-off payee outputs, many unknown outputs and many inputs, plus the 4,000-output cooling-off report `< 5 MB` bound. |

## Dependencies

[`aegis-check`](../aegis-check/README.md) and `serde_json` (`default-features = false, features = ["alloc"]`; `work-harness` as a dev-dependency only), all offering permissive licences allowlisted in [`deny.toml`](../../deny.toml).
