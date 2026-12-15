# What must an independent verifier establish?

[Continuon Aegis](README.md) · Proposed proof obligations for 2027

**Target.** A replacement team can rebuild a small decision program, independently check a proof about the exact executable and recover the same conclusions from the original evidence. Each result must identify the input boundary it covers. All obligations below are open.

## 1. Freeze the meaning before writing proofs

A reviewer records a versioned reference for the [decision rules](README.md#decision-rules), admissible inputs, failure conditions, policy, arithmetic, transaction semantics, observations and assumptions. Include all definitions reachable from the statements, with the original reference held outside the prover's working tree. Identify amendments and replay affected obligations against the new revision. Never carry a result to a new executable by name alone.

Use natural numbers for reference amounts and checked integers for implementations. An absent amount is distinct from zero. Define a granted order by its unique identity, nonempty input set and debit (verified inputs less independently matched owner-only change). Require consistent duplicate handling and complete funding facts. Use the following notation.

- `E` denote the finite set of live orders after anchored reconciliation, `p` the distinct candidate, `paid` the deduplicated settled debit and `B` the current snapshot balance after settlements.
- `F(S)` contain every subset of S with pairwise disjoint inputs, including the empty subset. In this trial those conditions suffice for joint feasibility.
- `D(T)` be the sum of debits in T. Define `M(S)` as the maximum of `D(T)` over `F(S)`.

Check the four reported quantities against an independently written reference.

| Field | Reference value |
| --- | --- |
| Before | `paid + M(E)` |
| If authorized | `paid + M(E ∪ {p})` |
| Further debit if p confirms | Maximum of `D(T) − D({p})` over feasible T containing p |
| Minimum retained if authorized | `B − M(E ∪ {p})` after establishing that the maximum cannot exceed B |

Conditional confirmation removes competing orders. Subtracting the candidate from the unconditional maximum gives the wrong answer in [case B](trial.md). The debit still possible after confirmation is zero, even though 40,000 minus 31,000 equals 9,000.

## 2. Obligations and distinguishing cases

| ID | Required statement | Evidence that the statement distinguishes behavior |
| --- | --- | --- |
| V1 · Exact accounting | For each maximum, return a feasible witness with that value and prove that every eligible subset is bounded by it. Cover ties and the empty set. | A needs both orders. B needs the old order alone for the unconditional maximum. K admits only the candidate and the empty set. |
| V2 · Decision | MATCH implies all required policy checks, including `paid + D(T) ≤ budget`, `B ≥ floor + D(T)` and `inputs(T) ∩ protected = ∅` for every feasible T in the combined search. For complete supported inputs satisfying every rule, return MATCH. Preserve established violations when unrelated evidence is missing. | B must succeed, A must fail, C must remain UNKNOWN and I must preserve both findings. L fails only on protection. M tests settlement. An always-UNKNOWN program fails. |
| V3 · Evidence and bytes | For every complete report (MATCH, REJECT or UNKNOWN), each factual field must agree with the independent interpretation of the bound evidence or explicitly record why it is unknown. Cover prior and candidate transactions, funding, change, fees, digest, policy, debits, violation witnesses, recovery eligibility, freshness and conditional ceilings. Require all supported known fields. | C’s known debit, Isolated’s ceiling despite UNKNOWN, D, E, F, H and J plus two otherwise equal proposals with a different output order. Recompute the transaction and digest for each. |
| V4 · Authority through time | In the isolated funding model, every allowed history preserves the reserve even if operating orders are withheld, copied, reordered or held by both agents. | Require a reachable operating payment. The shared-funding witness must invalidate the 60,000 claim. Unresolved evidence must suppress it. |
| V5 · Executable | Under stated loader, memory and I/O assumptions, each complete decision emitted by the pinned executable refines the frozen reference. Include failure paths and demonstrate successful completion on supported inputs within stated bounds. | Replay both a reachable MATCH and a rejection against the actual binary. Test incomplete output separately at the consumer boundary. |

An example or test helps evaluate a statement. It cannot establish the universal result. A proof of V1 alone supports no claim about a PSBT, a screen or a signing device.

### V4 requires two separate arguments

First define physical transitions independently of the desired conclusion. Model the opening outputs, parties, signing requirements, already issued approvals, eligible recovery paths, elapsed blocks and permitted settlements. Define the coalition's actions by those rules. Do not define a permitted transition as one that preserves the reserve.

Then prove by induction that the reserve remains outside coalition control on every reachable state up to the stated horizon. Show that arbitrary operating orders cannot enlarge the initial operating allocation. Require an initial state, at least one spend and a handover on a reachable trace. Include an explicit case where a timed path alters who can spend.

Separately justify why the supplied evidence describes this model. Label each premise as observed, stipulated for the experiment or unknown. If an independent reader cannot establish a premise, retain the conditional theorem and withhold its application. The [threat model](threat-model.md) defines this distinction.

## 3. From specification to executable

1. **Reference and checks.** A second implementer computes expected facts without importing the candidate reader or its generated outputs. Use the paper examples, independently decoded fixtures and a private regtest history. Enumerate all subsets for the at-most-16-order reference. A feasible witness alone proves only a lower bound.
2. **Lean model.** Aim first at V1, V2 and V4. Separate definitions from proof terms. Follow [Architecture §8](../ARCHITECTURE.md) and the repository's locked-statement discipline for any later Lean contribution. Check for uninhabited premises and verify the transitive axiom set against the three permitted standard axioms.
3. **Small binary.** Start V5 with a deterministic offline accounting program consuming a bounded decoded record. Pin its AArch64 ELF bytes and prove the relation from input frame through output frame. The decoder, snapshot, operating system and display remain explicit assumptions at this stage.
4. **Full decision path.** Extend the executable proof to V3 and V2 together, from the original candidate and prior PSBT bytes, instructions, history and control evidence through reconciliation and the complete machine-readable report. Include the human-summary formatter and prove it preserves values, scope, conditions and unknowns. Physical display remains outside the theorem. Include checked arithmetic, resource limits, malformed input, all error exits and output framing. Identify unproved hashing, script or system contracts by name. A decoder left outside the theorem limits the claim to decoded records.
5. **Independent replay.** Give a second team the frozen statements, source, toolchain pins, build recipe, binary digest, proof objects, approved definitions and checker instructions. Require byte-identical rebuild and kernel replay without the original prover, hosted service or network access after acquisition. Publish discrepancies and resource use. A matching build and a checked theorem are separate results.

Use [AlphaProof Code's published artifacts](https://github.com/google-deepmind/code-verification) as a methodological reference. Evaluate the AArch64 semantics, theorem comparison and replay tools on one small case first. Pin compatible versions independently of Core and review licensing before reuse. Availability of the research artifacts does not guarantee access to the original proof-generation infrastructure.

## 4. Record exactly what passed

For every claim publish its ID, statement and definition digests, assumptions, covered bytes, excluded components, evidence locations, checker versions, replay outcome, wall time and peak memory. Include the reviewer and date. Follow [#190](https://github.com/post-quantum-reserve/core/issues/190).

| Outcome | Evidence |
| --- | --- |
| Checked proof | Kernel accepts the claim against the original approved definitions and permitted axioms. |
| Checked disproof | Kernel accepts the negation or a witness proving the claim false against the identified object. |
| Inconclusive | Missing artifact, changed reference, failed build, timeout, unverified assumption needed for application or unsuccessful proof search. |

Keep test observations separate. A failed proof on a changed implementation supplies no disproof. Include an equivalent implementation that should still satisfy the statement. Inspect any disagreement before changing the reference.

A complete result excludes physical device integrity, the human's view of the screen, undisclosed reserve approvals, future chain selection and correctness of independent Bitcoin implementations unless separately established. No result here authorizes signing or changes Core consensus.
