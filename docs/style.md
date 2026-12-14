# Writing style for Continuum docs

A short word list for README, RFC and docs prose. Spec text and code keep their exact terms.

**Use**
- "Continuum" for the project and network. Use lowercase "continuum" for the currency and for amounts, including "1 continuum" and "25 continuum". Use "atoms" (10⁻⁸ continuum) in technical text.
- Keep existing identifiers such as `PQR-MAINNET-V1:` and `pqr-self-verify` verbatim. They do not specify a ticker.
- "21 million maximum" (not "21M hard cap that will be reached").
- "Pre-launch: no coin exists yet" anywhere money is mentioned before Mainnet.
- "Hash-based signatures" before "SLH-DSA-128s" for general readers.
- "Frozen base layer" or "ossified after launch".

**Define on first use**
- **AI-safe** means "no admin keys or governance for AI-run Sybil swarms to capture, and mining designed to resist hardware dominance by AI hyperscalers". Without a definition it reads like AI-safety research.
- **Store of value** means "built for long-term saving, not for fast payments".

**Drop**
- "Immaculate", "clean-slate" (once is enough), and "Legacy Store-of-Value chains". Show the difference rather than grading it.
- Implementation details in names ("Direct `u128` …").
- Bare "Ratified" for anything Mainnet can still change: say "Ratified for Testnet v0".
- "Expanding Frontier" as a name for the schedule. Say "the emission schedule" and give the one-sentence rule. Issue titles and history can keep the old name.

**Avoid in front-page text**
- USDC amounts, credit points and leaderboards. They belong in CONTRIBUTING and LEDGER, not in the pitch.
