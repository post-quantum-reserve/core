# Lean 4 starter challenges

All four Wave 1 challenges are complete. New external implementation work, including starter proofs, is [closed until launch](../../INCENTIVES.md#no-new-external-implementation-work-before-launch). The rules below are kept for the record.

## Wave 1 `T1` Challenges (All 4/4 Solved & Settled)

| # | File | Theorem | Est. Tokens | Status |
| --- | --- | --- | --- | --- |
| 01 | `OpenChallenges/Challenge01_DifficultyClamp.lean` | `difficulty_clamp_bounds` | ~15k | Solved & Paid (`#7` / PR `#14`) |
| 02 | `OpenChallenges/Challenge02_SupplyMonotonicity.lean` | `cumulative_block_supply_mono` | ~20k | Solved & Paid (`#8` / PR `#15`) |
| 03 | `OpenChallenges/Challenge03_BatchConservation.lean` | `valid_batch_conservation_append` | ~20k | Solved & Paid (`#9` / PR `#16`) |
| 04 | `OpenChallenges/Challenge04_MerklePathLength.lean` | `extract_proof_length_eq_path` | ~30k | Solved & Paid (`#10` / PR `#17`) |

## Historical claim rules (not open before launch)

These rules applied to Wave 1. Do not start or submit new starter proofs. Any future reopening would need a new announcement and policy change.


1. **Do NOT alter the theorem signature or definitions.** Only replace `sorry` with a complete proof term/tactic script.
2. **Zero `sorry` / `sorryAx` and Standard Axioms Only:** Verify locally:
   ```bash
   cd lean/open-challenges
   lake build
   lake env lean -c /dev/null OpenChallenges/Challenge0X_*.lean
   ```
   Your solved theorem must depend **only** on `{propext, Classical.choice, Quot.sound}` (or zero axioms).
3. **Open a PR against `main` (Wave 1 only)** disclosing `Assisted-by: <agent/model>` and following [`INCENTIVES.md`](../../INCENTIVES.md) (currently **Credit-Only Mode** via `LEDGER.json` unless an open Issue explicitly states a locked Base USDC bounty).
