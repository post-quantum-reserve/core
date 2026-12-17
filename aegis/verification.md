# What must an independent verifier establish?

[Continuon Aegis](README.md) · Proposed proof obligations for 2027

## Bitcoin payment guarantees

Start with one independently approved regtest P2WPKH payment. [PaymentGuaranteesSpec.lean](payments/PaymentGuaranteesSpec.lean) contains proposed statements only. Type-check it by hand with `lean aegis/payments/PaymentGuaranteesSpec.lean` from the repository root using Lean 4.36.0. CI does not compile it yet: wiring that is step 1 below, and only the `L005` text lint runs today. All five proofs remain open.

| Contract | Required result | Distinguishing case |
| --- | --- | --- |
| P1 Payment integrity | Exactly the instructed 22-byte P2WPKH script and amount once, plus positive change to a distinct independently derived P2WPKH script not reusing any spent funding script, in either order. | Swap order successfully, reject a non-P2WPKH or reused change script, a second payee or a changed final script byte. |
| P2 Conservation | Distinct verified P2WPKH funding outputs equal all outputs plus fee and also equal change plus debit. Compute in satoshis within the money range. | Reject duplicate outpoints, an output deficit or intermediate overflow. |
| P3 Authority | Authenticate a fresh instruction, network context and exact distinct 32-byte/u32 authorized outpoints. Enforce version 2, final sequences, locktime 0, empty scriptSigs, no witness and inclusive fee and debit caps within `Limit` before SignTx. | Accept equality at each cap, reject one satoshi over, caps above `Limit` or witness-bearing proposals. Hold missing evidence. |
| P4 Presentation | Independently reading the summary recovers network context, decision, ordered outpoints and outputs, payee, change, fee and debit, distinguishing unknown from zero without exposing approval bytes. | Reject unknown amounts reported as zero, swapped fee and debit, or identical summaries for reordered proposals. |
| P5 Execution integrity | Only request signing of the matched bytes, accept signer returns only after a matching request, and submit only the returned transaction after witness stripping recovers those exact bytes and every signature verifies against its verified funding output (script and value). | Reject an unrequested or reordered signed result, a mismatched funding script or one invalid witness. |

`KernelContract` composes raw-byte decoding with P1–P3 (`DecisionContract`) for the V5 kernel boundary, while `PaymentContract` composes `KernelContract` with P4 and P5 for one end-to-end attempt. Require success on every valid in-profile case. Both HOLD and REJECT withhold approval and forbid fabricated amounts when funding or change evidence is missing. The statement leaves detailed HOLD-versus-REJECT classification open. Freeze the independent decoder, summary reader, witness stripping and signature semantics before proving refinement. Network comes from authenticated `Evidence.network`, since raw transaction bytes do not encode it. `Evidence.coin` binds each verified outpoint to both its funding `script` and `sats`. Evidence must bind the instruction, account, change derivation, funding and chain state to this attempt. A Boolean supplied by a wallet cannot establish authenticity.

The [regtest harness](payments/experiments/regtest/README.md) exercises parts of P1–P3 and P5 for one to three inputs and exactly two outputs. Authentication, freshness, spendability evidence, faithful human presentation and control of a compromised host remain open. A post-sign check can stop this host's submission only. No measured advantage over Suite or Sparrow follows.

## Archived reserve work · V1–V4 on hold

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
| V5 · Executable | Under stated loader, memory and I/O assumptions, each execution of the pinned payment kernel refines the frozen raw-byte P1–P3 `KernelContract` under the named evidence contracts. Include failure paths and demonstrate successful completion on supported inputs within stated bounds. | Replay both a reachable MATCH and a rejection against the actual binary. Test incomplete output separately at the consumer boundary. |

An example or test helps evaluate a statement. It cannot establish the universal result. A proof of V1 alone supports no claim about a PSBT, a screen or a signing device.

### V4 requires two separate arguments

First define physical transitions independently of the desired conclusion. Model the opening outputs, parties, signing requirements, already issued approvals, eligible recovery paths, elapsed blocks and permitted settlements. Define the coalition's actions by those rules. Do not define a permitted transition as one that preserves the reserve.

Then prove by induction that the reserve remains outside coalition control on every reachable state up to the stated horizon. Show that arbitrary operating orders cannot enlarge the initial operating allocation. Require an initial state, at least one spend and a handover on a reachable trace. Include an explicit case where a timed path alters who can spend.

Separately justify why the supplied evidence describes this model. Label each premise as observed, stipulated for the experiment or unknown. If an independent reader cannot establish a premise, retain the conditional theorem and withhold its application. The [threat model](threat-model.md) defines this distinction.

## 3. Active payment verification plan

1. **Freeze first.** Commit the statements, concrete reachable definitions (`decode`, `readView`, `witnessed`, `strip`, `checkSig`, `owns` and `changeAt`), assumptions and positive and negative fixtures separately from proofs, and wire CI Lean 4.36.0 type-checking (steps 3 and 4 must use the same Lean version or a kernel-checked bridge to it; the #232 ProofLib pilot currently pins 4.35.0), `L005` axiom/sorry checks and `G1` spec-lock coverage before proof PRs begin. Obtain independent non-authoring-family review under AGENTS.md §1.7. A changed statement restarts review.
2. **Check semantics at source.** Keep general PSBT parsing, descriptor and address handling, P4 presentation and P5 execution outside V5. The only parsing inside V5 is the kernel's own minimal reading of the raw unsigned transaction in step 4: its consensus serialization of version, inputs, outputs, scripts and locktime. PSBT, descriptor, address and BIP32 handling that produce or explain those bytes stay outside V5 and are checked here. Compare decoding, descriptors, BIP32, script encoding, BIP143, stripped identity and signature handling against Core 29.0 and the recordings. Use Lean references and bounded checks such as Kani with published bounds. Name SHA-256, RIPEMD-160 (for HASH160 over 33-byte compressed keys) and secp256k1 contracts, including strict DER, low-S and sighash-byte framing for `checkSig`. Reuse audited implementations whose licences pass `G0`, checked against published test vectors and differentially against Core 29.0 on valid and malformed inputs, rather than proving them. Prove the P4 summary round trip with an independent reader. For P5, check the signing request against the approval and verify the exact returned bytes and every witness before submission. Test transport, protobuf, RPC, CLI and UI against recordings and manual observations. Physical display and consent remain outside the theorem.
3. **Measure ProofLib V2 first.** Use [DeepMind's infrastructure](https://github.com/google-deepmind/code-verification) on the unchanged 132-byte recipient object from #232. Translation alone does not prove its 0/1/2 contract. Require IRFnOk, loop, memory and ABI obligations, and a Lean-checked counterexample to the return contract for the shortened loop. Separate library and marginal cost, peak memory, elapsed time, proof size and iterations. Proceed only if CI memory suffices and work takes hours rather than days.
4. **V5 binary scope.** Prove that every execution of one pinned, heap-free `#![no_std]` AArch64 decision kernel, built with a pinned compiler, target, codegen flags, path remapping, standard library and (if linked) linker, refines the frozen raw-byte `KernelContract` (`decode` + P1–P3 `DecisionContract`) under the stated evidence contracts. State whether V5 covers one relocation-free object section or a linked image. A MATCH is only as sound as the `Instruction` and `Evidence` that step 2 code decodes and passes in, including each funding script and value and the change script, so state that assumption with the theorem, not only as a fallback. The kernel makes no hashing or curve calls. Consume the entire raw unsigned transaction. Decode it strictly: minimal CompactSize encodings, no trailing bytes, and reject a zero input count, which is also the BIP 144 witness marker. Check each hint against the bytes or independent evidence bound to this attempt. Match the exact ordered list of distinct authorized outpoints and bind each to its verified funding script and value. Enforce the first profile: P2WPKH funding and outputs, one to three inputs, one payee plus positive change, version 2, locktime 0, final sequences, empty scriptSigs and no witness. This profile is a deliberate first step, not a restriction chosen to make the proof fit. Later profiles must keep real payment shapes, such as variable input counts within stated resource bounds, any output order, fresh change indices, changeless payments, anti-fee-sniping locktimes, RBF sequences and other standard script types such as P2TR, and anything that only fits by shrinking Bitcoin, such as fixed paths or single-input-only profiles, is out of scope. Classify every output, check arithmetic and enforce both inclusive caps within `Limit`. MATCH returns the exact original unsigned bytes. HOLD and REJECT return no approval bytes and forbid fabricated amounts when evidence is missing. Cover malformed lengths, all exits, memory, ABI, input and output framing with non-aliasing buffers, termination and resource bounds. Require Lean controls for skipped script bytes, omitted locktime, excessive fees, non-minimal CompactSize, trailing bytes and a witness-marker prefix. If this stalls, publish the obstruction and use source refinement or bounded parsing with a smaller kernel, and disclose any further decoded-input assumption.
5. **Independent replay.** Rebuild byte-identically and replay proofs against frozen digests without the original prover. Recheck on compiler changes. This result covers only the kernel on the specified machine. A host can bypass it until the kernel gates a signature. Two enforcement models are possible, and the kernel is the decision either one serves. For existing single-key P2WPKH addresses, no second key exists, so the gate is an isolated relay through which the signer receives bytes only on MATCH. A policy co-signer that releases its signature only on MATCH needs a later multi-key profile, because it cannot co-sign a single-key output. Either boundary must derive every digest and forwarded byte only from the approved bytes and verified funding coins, and must keep durable reservations of caps, outpoints and change across concurrent attempts, because `KernelContract` is stateless. Its key arrangement or channel, hosting, instruction and evidence authentication, replay protection and recovery still require separate design and approval. No system or custody security claim, even on this machine, follows from the kernel proof alone.

## 4. Record exactly what passed

For every claim publish its ID, statement and definition digests, assumptions, covered bytes, excluded components, evidence locations, checker versions, replay outcome, wall time and peak memory. Include the reviewer and date. Follow [#190](https://github.com/post-quantum-reserve/core/issues/190).

| Outcome | Evidence |
| --- | --- |
| Checked proof | Kernel accepts the claim against the original approved definitions and permitted axioms. |
| Checked disproof | Kernel accepts the negation or a witness proving the claim false against the identified object. |
| Inconclusive | Missing artifact, changed reference, failed build, timeout, unverified assumption needed for application or unsuccessful proof search. |

Keep test observations separate. A failed proof on a changed implementation supplies no disproof. Include an equivalent implementation that should still satisfy the statement. Inspect any disagreement before changing the reference.

A complete result excludes physical device integrity, the human's view of the screen, undisclosed reserve approvals, future chain selection and correctness of independent Bitcoin implementations unless separately established. No result here authorizes signing or changes Core consensus.
