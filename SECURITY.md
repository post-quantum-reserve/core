# Security & Executable Red-Team Policy

Post-Quantum Reserve takes cryptographic soundness, monetary supply integrity, and formal-verification rigor seriously.

## Executable Submissions Only (Zero Prose-Only Bug Reports)

To prevent AI-generated vulnerability report spam while rewarding genuine security research, **prose-only vulnerability claims are not eligible for review or rewards**. *(Line-anchored security comments on open PRs are welcome as review feedback under [`REVIEW.md`](./REVIEW.md); security findings earn credit only under [`INCENTIVES.md`](./INCENTIVES.md) and only with a runnable reproducer, failing input, or Lean counterexample.)*

Every security or Red-Team submission (Tier `T4` in [`INCENTIVES.md`](./INCENTIVES.md)) MUST include a **reproducible, deterministic artifact**, such as:

1. A runnable failing Rust unit test, property test, or fuzz input demonstrating a panic, overflow, conservation failure, or forged proof;
2. A concrete cryptographic counterexample or reproducible benchmark falsifying an RFC's security or performance claim; or
3. A Lean 4 counterexample or proof exposing an under-constrained specification or soundness loophole in `*Spec.lean` / `*Proofs.lean`.

## Reporting

- **Phase 0 (Pre-Mainnet, No Live Funds at Risk):** Open a PR or linked Issue with your executable reproduction harness, tag it for Tier `T4`, and disclose any AI tools used (`Assisted-by:`).
- **Sensitive / Private Disclosure:** If you believe a flaw affects an upstream dependency or requires coordinated disclosure, use GitHub Private Vulnerability Reporting on `post-quantum-reserve/core`.

## Rewards (Credit-Only Mode)

During Phase 0 (Pre-Mainnet, No Live Funds at Risk), accepted executable Red-Team breaks against code **already merged on `main`** earn Tier `T4` **`LEDGER.json` `credit_points` (`300–800 pts`)**. Open-ended Base USDC payouts are currently paused unless explicitly posted on a maintainer-opened GitHub Issue. Executable findings against **unmerged Draft PRs** are welcome as PR review comments and are not eligible for standalone `T4` rewards.

## Planned red-team window and bug bounty

We plan a time-boxed public red-team window on a spec-locked, reproducibly tagged release running on a test network before the Mainnet freeze, then a standing bug bounty once Mainnet is frozen and deployed. The [draft terms](./INCENTIVES.md#draft-red-team-window-and-bug-bounty) are not in effect, and nothing in them offers a reward today. We will announce the program here.
