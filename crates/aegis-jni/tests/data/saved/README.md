# What each version of the app saved

Each folder holds the files of one phone, written by the code of one commit.
`../../saved_records.rs` opens every set with today's code and uses every
action on it. The desktop smoke test (`aegis/android/jni-smoke`) opens the
refused payments and the chain snapshots with the app's Kotlin code (#725).

| Set | Commit | Why this one |
| --- | --- | --- |
| `1-9b20d26` | 22 December 2026 | The first app: ledger version 2, no scripts in the approvals, an imported chain file |
| `2-7e05eee` | 23 December 2026 | The build of the first phone test: ledger version 3, synced snapshots, backup check |
| `3-d755b24` | 25 December 2026 | The first test APK that passed the release gate: nonces, reports, the wallet's history |
| `4-f7ffee3` | 26 December 2026 | The last version before the timer (#706): `latest_seen`, `proven_keys` |
| `5-ab3d09e` | 26 December 2026 | Payee scripts in the approvals, the timer, `verified` in a summary |

| File | What it is |
| --- | --- |
| `config.json`, `ledger.json` | The two documents inside `aegis.sealed` |
| `chain.json` | What is inside `chain.sealed`. The first app had no sync, so there it is a file as the owner imported it |
| `refused.json` | The record of one refused payment |

The phone's life is the function `live` in `saved_records.rs`. The sets of
older commits were written by the same function in a test inside a checkout of
that commit. It leaves out what the version did not have: receive addresses
and the backup check in the first, and the check of the signed payment in the
first two. The wrapper of `refused.json` (`time`, `why`, `psbt`, `summary`) is
by hand, as `MainActivity.saveEvidence` writes it in all of them.

Everything uses published test keys. The settings of the chain source and the
container of the sealed files have not changed since they exist, so they have
no set of their own.

## When the phone saves something new

`the_newest_set_is_what_this_version_saves` fails then. If the change is
meant:

1. Let `live` use what is new, if it does not yet.
2. Write a new set, named with the next number and a word for the change:

   ```bash
   AEGIS_NEW_SET=6-payee-notes cargo test -p aegis-jni --test saved_records newest
   ```

3. Add it to `SETS` in the test and to the table above.

Never change or delete an older set. If a test fails on one, the new code
misreads the records of phones that are in use.
