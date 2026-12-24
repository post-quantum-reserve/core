# Security & Executable Red-Team Policy

Post-Quantum Reserve takes cryptographic soundness, monetary supply integrity, and formal-verification rigor seriously.

## Executable Submissions Only (Zero Prose-Only Bug Reports)

To prevent AI-generated vulnerability report spam while rewarding genuine security research, **prose-only vulnerability claims are not eligible for review or rewards**. The one exception is a [private report](#what-happens-to-a-private-report), which we read either way. *(Line-anchored security comments on open PRs are welcome as review feedback under [`REVIEW.md`](./REVIEW.md); security findings earn credit only under [`INCENTIVES.md`](./INCENTIVES.md) and only with a runnable reproducer, failing input, or Lean counterexample.)*

Every security or Red-Team submission (Tier `T4` in [`INCENTIVES.md`](./INCENTIVES.md)) MUST include a **reproducible, deterministic artifact**, such as:

1. A runnable failing Rust unit test, property test, or fuzz input demonstrating a panic, overflow, conservation failure, or forged proof;
2. A concrete cryptographic counterexample or reproducible benchmark falsifying an RFC's security or performance claim; or
3. A Lean 4 counterexample or proof exposing an under-constrained specification or soundness loophole in `*Spec.lean` / `*Proofs.lean`.

## Where to report

Choose by what the flaw affects. If you are unsure, report privately.

| The flaw affects | Report it |
| --- | --- |
| Code or specifications that nobody uses with real money yet: the pre-launch Layer 1, simulations, drafts, and Aegis builds not released for real funds | **Publicly.** Open an Issue or PR with your reproducer, tag it for Tier `T4`, and disclose any AI tools used (`Assisted-by:`). |
| Released software that people use with real money: any Aegis release for real funds and, after launch, the PQR node and wallets | **Privately.** Use [Report a vulnerability](https://github.com/post-quantum-reserve/core/security/advisories/new). |
| An upstream dependency, a signing device or another project | **Privately**, by the same link, so we can coordinate with its maintainers. |
| A leaked key, password or someone's personal data | **Privately**, by the same link. |

No PQR coin exists yet, and no Aegis version has been released for real funds. The private route for Aegis applies from its first such release.

Do not attach an Aegis payment report or payment file to a public Issue. It can show your addresses and amounts.

## What happens to a private report

1. **We read every private report**, even without a finished reproducer. Credit still needs a runnable one, as above. If a report turns out to concern only unreleased code, we ask for it to be made public under the rules above.
2. **We acknowledge it within 7 days.**
3. **We prepare the fix privately.** It gets the same tests and review passes as any other change. Maintainers keep the details out of public Issues, PRs, commit messages and CI logs until release.
4. **We publish the details when the fix ships.** The notice says which versions are affected and what users should do. The regression test and the review passes are published with it. If the fix has not shipped 90 days after the report, we publish a warning that says which software is affected and what users should do, without the details that would help an attacker. We update it every 30 days until the fix ships. Two kinds of flaw keep a last date: if no software release can fix the flaw, for example because it lies in the frozen Layer 1 rules, or if the flaw speeds up mining, we publish the details within 90 days of the report. A mining speed-up that no software release can fix follows the shorter limit in the [mining fairness pledge](./docs/mining-fairness.md).
5. **We do not ship silent security fixes.** Release notes say when an update fixes a security flaw, so users know to install it.

We read and acknowledge reports about leaks and other projects in the same way. We do not publish leaked data, and we agree the timing of an upstream flaw with that project.

If a flaw is already being exploited, we may warn users before a fix is ready.

After Mainnet, a repair to Layer 1 must also meet [`CONSTITUTION.md`](./CONSTITUTION.md) §1.7. The release that carries the repair publishes the replayable test. We keep that test minimal: a failing input for the rule, with no code for attacking live nodes. It can still help an attacker, so install the release promptly.

## Rewards (Credit-Only Mode)

During Phase 0 (Pre-Mainnet, No Live Funds at Risk), accepted executable Red-Team breaks against code **already merged on `main`** earn Tier `T4` **`LEDGER.json` `credit_points` (`300–800 pts`)**. Open-ended Base USDC payouts are currently paused unless explicitly posted on a maintainer-opened GitHub Issue. Executable findings against **unmerged Draft PRs** are welcome as PR review comments and are not eligible for standalone `T4` rewards.

## Planned red-team window and bug bounty

We plan a time-boxed public red-team window on a spec-locked, reproducibly tagged release running on a test network before the Mainnet freeze, then a standing bug bounty once Mainnet is frozen and deployed. The [draft terms](./INCENTIVES.md#draft-red-team-window-and-bug-bounty) are not in effect, and nothing in them offers a reward today. The final terms will say how to report during the window. We will announce the program here.
