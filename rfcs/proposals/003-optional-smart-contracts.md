# Continuon · Optional smart contracts and native settlement

- **Target** [RFC-003][rfc] · Draft proposal for discussion · 14 December 2026
- **Author** `@richardmentormatch` · Assisted-by: OpenAI Codex (GPT-6)
- **Recognition** Credit-only policy. No reward or credit requested.

[Research #154][i154] · [#155][i155] · [Spend conditions #105][i105] · [Independent signing #144][i144]

## 1. The decision

**Let applications combine agreements into one proposed payment. Keep every validator independent of the applications.**

Imagine an agent renting an hour of computing time. It also needs a storage reservation from another seller. Either purchase alone is useless. The agent should be able to say “buy both for at most 10,100 atoms including fees” and approve one transaction. Neither seller needs access to the agent’s savings. A person who only holds Continuon should be able to ignore both markets forever.

The parties choose where the contract runs. Only the parties need its rules. Nodes apply the same consensus rules they use for ordinary transfers. Each party independently checks the proposed outcome before signing. Continuon orders and settles the resulting native transfers. The chain can establish that both sellers were paid together. The parties still need evidence that the reservations are valid, and the providers still have to deliver.

**Recommendation.** Test that boundary with synthetic transactions. Keep the [Constitution][constitution] intact and clarify the role of applications in [Architecture §4.4][arch]. If the experiment succeeds, publish the minimum information a second wallet needs to check a proposal and recover its records. Leave the programming language, marketplace, wallet and service provider open to competition. A common execution network, bridge, token or new consensus rule is unnecessary for this experiment.

This draft uses *Continuon* as the working name for the pre-launch project called PQR in the [reviewed snapshot][base]. It proposes no activation, wallet default, reward, new Testnet gate or ratification of a Mainnet feature.

### Which capabilities carry over?

| User goal | Proposed mechanism | Limit |
| --- | --- | --- |
| Combine independent apps in one purchase | Assemble all payment legs before anyone signs. Each party checks the complete transaction. | Every input owner must cooperate. Applications cannot call one another during block validation. |
| Let an agent follow spending rules | Give an independent signer a limited operating balance and a local policy. | The signer enforces the policy. A released signature can outlive the order. |
| Resell a unique reservation | Spend the output associated with the old right and designate a new one in the same transaction as payment. | Buyers need a trusted origin and the relevant history. Issuers can default or issue conflicting claims. |
| Buy verified work | Check an available result locally, then authorize payment. | A result produced later cannot collect a payment from an absent signer by itself. |
| Run an automated exchange or lending market | An external service can quote prices, match orders or maintain its own state. | Shared liquidity, liquidations and enforceable exits require their own authority. No native guarantee follows from a quoted balance. |

[Ethereum][eth] lets applications call deployed contracts. [Solana][sol] executes several instructions together. Here, applications **compose before signing**. They can agree on the same coin movements without sharing a runtime. An application needing a public program that anyone can invoke against shared state needs a different execution environment. This design offers neither EVM nor Solana program compatibility.

## 2. Constitutional fit

[Constitution §§1.3–1.4][constitution] protect permanent Layer 1 rules and independent verification. [Architecture §4.4][arch] sets the current spend and proof boundaries. This proposal works within both. It preserves zero premine, pure proof-of-work issuance, the independently auditable cap, permanent Layer 1 rules and independent validation. It introduces no cryptographic primitive, trusted setup, implementation dependency or privileged access to block space. Existing post-quantum, licensing and verification requirements continue to apply.

**Removal test.** Delete every participating app, index, proof service and coordinator. A fresh node must still reach the same validity and chain-selection decisions given the same chain data. A holder with the ordinary recovery material must still be able to locate and spend unrelated savings. A lost reservation can remain unverifiable. The wallet must make that difference clear before purchase.

## 3. How applications work together

### What developers build

Each application can offer a local program, a hosted service or a client for another network. The useful common interface is a **proposal a wallet can check without trusting the proposer**. It has three parts. These are roles for the experiment, with no new wire format.

| Part | Minimum information | Who decides |
| --- | --- | --- |
| Order | Required results, acceptable counterparties, budget, allowed inputs, latest signing time | The owner keeps the authoritative copy locally. |
| Proposal | Exact unsigned transaction, previous outputs, terms for each obligation, relevant histories and the rule versions used to check them | Any coordinator can assemble it. Each signer independently checks the full payment and its own required evidence. |
| Receipt | The final transaction ID, the block and depth observed, and separately exportable evidence for each obligation | Each participant can reconstruct what settled and identify what remains unknown. |

For example, an auction can match bids outside the chain. An agent can combine the winning offer with a spending limit and an invoice split between two providers. Different wallets can use different programs to check the same outputs. The signer receives data and applies its own approved checks. It never needs to execute code supplied by the bidder.

**One rule for composing applications.** If the trade requires a fact to remain true until inclusion, identify what makes it true at that moment. Consuming a specific unspent output can exclude a competing transfer. A price quote, a local simulation or a warehouse inventory check can go stale while signatures are collected. Unless a fixed native rule enforces the condition, disclose who bears that risk or decline the trade.

### From proposal to payment

| Step | Responsible party | What crosses the boundary |
| --- | --- | --- |
| 1 · Set limits | Buyer or delegated signer | A local order names the network, required outcomes, acceptable issuers, price and fee limits, allowed inputs and latest time to sign. |
| 2 · Propose | Any app or coordinator | One unsigned transaction, previous outputs and supporting records. A coordinator receives no spending key. |
| 3 · Verify | Each participant | Check the exact economic effects, each required record and its history. Save recoverable copies before releasing a signature. |
| 4 · Authorize | Each input owner | Sign the complete transaction for the inputs they control. A changed fee, recipient or other payment leg requires new signatures. |
| 5 · Settle | Ordinary nodes | Apply the existing rules. Users record the block, chain tip and confirmation depth. Apps separately report rights and delivery. |

The signer starts from its own network identifier, keys, order and independently verified previous outputs. It reconstructs recipient amounts, burns, fee, owned change, net debit and earliest inclusion conditions. An app label such as “change” carries no authority. Unknown ownership, conflicting instructions or missing required evidence stop signing. The trial requires a fresh chain check before an authorization leaves the owner’s control. If an offline signer cannot check the chain, the owner needs an independent check before release. Even a fresh check cannot guarantee inclusion.

Keep savings keys and application outputs separate. Reserve the exposure of every released authorization against the operating budget, including across restarts. Reconcile conflicting spends and reorganizations before reusing capacity. A local deadline stops new signatures. The [height fields][wire] set earliest inclusion, so an earlier signature may still settle later. Replacing a coordinator or deleting an app cannot recall it.

This is an information requirement for the [#144 experiment][i144]. Compare existing transaction data with a separate signing package before defining a format. [BIP 174][psbt] illustrates the separation of preparation and signing. Its encoding is specific to Bitcoin.

### Worked example · Two sellers, one decision

A buyer offers 6,000 atoms for compute and 4,000 for storage. Each seller controls a one-atom output already associated with a reservation. The buyer funds the purchase with one 15,000-atom input. Under the Testnet v0 target, each owner signs a different input with `SingleSig`. Nobody shares control of a deposit.

| Input or output | Atoms | Interpretation |
| --- | ---: | --- |
| Inputs 0, 1, 2 | 1 + 1 + 15,000 | Compute seller, storage seller, buyer |
| Outputs 0, 1, 2 | 6,001 + 1 + 0 | Seller proceeds including the returned atom, buyer’s compute output, record digest |
| Outputs 3, 4, 5 | 4,001 + 1 + 0 | Seller proceeds including the returned atom, buyer’s storage output, record digest |
| Output 6 | 4,898 | Ordinary buyer change |
| Fee | 100 | 15,002 in less 14,902 out |

If the transaction confirms, the buyer controls 4,900 atoms from it, including two dedicated one-atom outputs. Net debit is **10,100 atoms**. The 100-atom fee is illustrative. If either seller withholds its signature, this transaction cannot settle. Once all signatures are released, whoever holds the complete transaction may submit it. There is no guaranteed execution time, cancellation window or refund.

**Why involve the chain?** For a nontransferable purchase, keep a private invoice and make an ordinary payment. A digest can bind a record to a payment, but two buyers could still hold two receipts. When resale matters, both would have to consume the same earlier output. Only one such spend can survive on a given valid chain. This says nothing about a provider issuing a second origin for the same physical resource.

### Could a replacement agent find an omitted offer?

Take the purchase above and call the sellers A and X. The buyer also invited B for compute and Y for storage. **The same 10,100-atom payment can be the cheapest eligible purchase in one history and 200 atoms too expensive in another.** A receipt alone cannot distinguish them.

In the [procurement experiment][i189], all sellers offer identical terms within their category. Any pair works. Before collecting quotes, the buyer fixes the job, eligible sellers or venue, closing rule, 10,100-atom cap and selection rule. Minimize total debit including a 100-atom fee, breaking ties by seller IDs. These are synthetic offers. No coin exists yet.

| Evidence recovered after the coordinator disappears | What a replacement can establish |
| --- | --- |
| Only A (6,000) and X (4,000) | A + X fits the cap. Coverage of the four invitations is unknown. |
| The same offers plus explicit final declines from B and Y | A + X wins at 10,100 among the four invitees. |
| B quotes 5,900 and Y quotes 3,900 instead of declining | B + Y wins at 9,900 in all 24 arrival orders. |
| A separately authorized open venue also records Z offering storage for 3,700 in time | B + Z wins there at 9,700. Z was outside the four invitations. |

**Start with direct replies.** Keep one authenticated final quote or decline per invitee bound to the request and terms. A single coordinator can forward the same records. A missing reply, conflicting prices or a summary from the coordinator leaves the buyer unable to verify coverage. If the order requires complete coverage, withhold a new signature until it can be checked.

**Test a replicated bulletin board only for a job that needs it.** Independent offers need no common arrival order. An open auction needs evidence about which offers qualified. [Setchain][setchain] groups unordered submissions into agreed batches. [pod-core][pod] lets a reader establish a round before which no unseen submission can later be confirmed, under its replica and timing assumptions. Some visible bids can still have uncertain timing. The paper's auction protocol adds a sequencer and a network delay bound.

<details><summary>What the synthetic cutoff test checks</summary>

The [automated replay][procurement] assumes six known observers, a fault budget of one Byzantine observer and no additional omission faults. It starts with authenticated, gap-free log prefixes as a premise. It computes the timestamp bounds in [Algorithm 3][pod] for those parameters. The buyer requires confirmation strictly before round 10. First check that unseen bids cannot qualify. Then check each visible bid. If its bounds span the cutoff, this buyer declines to decide.

Give each observer a timestamp of 9 or 10 for Z. Of the 64 assignments, seven establish timely eligibility, seven exclude Z and 50 leave timing unresolved. These are exhaustive cases for two timestamps, with no probabilities attached. If only A's eligibility is uncertain, B + Y still wins with or without A. A stable price and a complete list of qualifying offers are separate claims.

This tests arithmetic and buyer policy only. Signature verification, log construction, real delays, independent implementations and the full auction protocol remain untested. Compare retained bytes, post-quantum verification cost, refusals and disclosure of losing bids before recommending any service.

</details>

**Check outstanding authorizations separately.** In the [handover exercise][i183], assume A + X and B + Y already have all signatures. If both spend the same buyer output, at most one can settle on a single valid history. The older purchase can still win. If the replacement uses a second independent output, the two purchases can cost 20,000 together. A new ranking cannot withdraw the original signatures. No board result can authorize a spend, establish delivery or change block validity or chain selection. Ordinary savings must remain recoverable if every observer disappears.

### Six outcomes to check

Expand each case to compare the native payment, both reservation records and delivery. These are expected observations in the experiment. Each case starts independently with the same two sellers and assumes no unrelated spend.

<details><summary>1. All three parties sign and the purchase confirms</summary>

All three owners sign the same transaction. Assume it confirms on the active chain, the buyer retains both histories and service has yet to begin.

| Buyer debit | Compute right | Storage right | Delivery |
| --- | --- | --- | --- |
| 10,100 atoms | Buyer | Buyer | Unverified |

</details>

<details><summary>2. The storage seller withholds its signature</summary>

The storage seller withholds its signature. The proposed transaction cannot pay the compute seller alone. Any released signatures still need to be tracked.

| Buyer debit | Compute right | Storage right | Delivery |
| --- | --- | --- | --- |
| No payment | Seller | Seller | No order |

</details>

<details><summary>3. The buyer lacks the storage record before signing</summary>

One required storage record is missing. The buyer’s local policy blocks the order even though a node would never ask to see that file.

| Buyer debit | Compute right | Storage right | Delivery |
| --- | --- | --- | --- |
| No payment | Seller | Unverified | No order |

</details>

<details><summary>4. The storage record disappears after confirmation</summary>

The buyer loses the private storage record after confirmation. Under the proposed rules, the compute reservation remains checkable. The chain cannot recover the missing file.

| Buyer debit | Compute right | Storage right | Delivery |
| --- | --- | --- | --- |
| 10,100 atoms | Buyer | Unknown | Unverified |

</details>

<details><summary>5. The storage provider refuses to deliver</summary>

Both records check out. The storage provider refuses to deliver. There is no automatic refund in the proposed transaction. The buyer must rely on a separate remedy.

| Buyer debit | Compute right | Storage right | Delivery |
| --- | --- | --- | --- |
| 10,100 atoms | Buyer | Buyer | Storage refused |

</details>

<details><summary>6. A reorganization removes the confirming block</summary>

The block that contained the purchase leaves the active chain. Until the replacement history is checked, the buyer cannot assume either ownership or cancellation. The signed transaction could be included again.

| Buyer debit | Compute right | Storage right | Delivery |
| --- | --- | --- | --- |
| Rechecking | Unknown | Unknown | Check separately |

</details>

### A record that another wallet can read

Use this small convention only for the experiment. It extends [#154][i154] to one or two independently transferable rights. Each buyer starts from an independently accepted issuer, rule version and original output identified by transaction ID and output index. A replacement reader also needs the retained records and a sufficiently complete view of the active chain.

- **Match by position.** For `n` rights, the first `n` inputs are the designated outputs in agreed order. The last input funds the purchase. Seller input `i`, numbered from zero, maps to outputs `3 × i`, `3 × i + 1` and `3 × i + 2` for proceeds, successor and commitment. One ordinary change output follows. Require exactly `n + 1` inputs, `3 × n + 1` outputs and one dedicated one-atom successor per right. The buyer must establish that the successor keys are distinct, controlled by the buyer and separate from ordinary change. A reader can compare the public locking digests but cannot infer who holds the keys. Only the designated seller inputs may advance a right. Spending a designated output in the funding position ends its history under this convention.
- **Bind each record separately.** Use a fixed, versioned application encoding with unambiguous field boundaries. Include network genesis, origin, prior output, seller input index, price, proceeds destination, successor index and lock, agreed terms and a fresh 32-byte random salt. Hash the domain-separated record with SHA3-256 into that leg’s zero-burn `BurnData` output. Pin the rules locally. Allocate no new consensus tag.
- **Avoid circular references.** Derive the new output identifier from the confirming transaction ID and the specified index. The record never contains its own transaction ID. The three signatures each bind the ordered inputs and outputs, including both commitments, under [Wave 2 §4.4][wire].
- **Keep recovery independent.** The buyer checks both histories before signing. A later holder needs only the records for the purchased right and the underlying chain transactions. One missing private record should leave the other right checkable. A salt does not hide amounts, timing, transaction structure or the association between sellers.

A reader follows the designated output forward from its origin. For each right, check its own seller input, payment amount, successor and digest against the associated private record. Check the other leg’s public layout only. A missing or invalid private record for one leg must never silently invalidate the other leg. This separation is an application rule to test. At each step it checks that the active chain spent the previous output, the public layout matches, and the committed record continues that same right under the pinned rules. The work grows with the number of transfers and the chain data needed to trace them. A local work or storage limit must produce an incomplete result. The app is responsible for retaining history. Nodes acquire no obligation to index it.

| Observation on the chosen chain | Reservation report |
| --- | --- |
| Complete valid history ends at an unspent successor | Report its controlling lock and depth. Assert local control only with independent key evidence. |
| Missing history, stale chain view, unsupported version or an offered record that fails to match the digest | **Unknown.** Seek the missing evidence. Do not infer that the previous owner retained the right. |
| A confirmed spend demonstrably violates the pinned public layout, or the authentic record violates the transfer rules | **Ended under these rules.** An ordinary coin sweep can do this. The native spend stands. |
| A block is displaced | Withdraw dependent conclusions and replay from the last common point. Show pending or unknown until the new history is checked. |

[RGB’s transfer records][rgb] and [single-use seals][seals] are precedents for recipients checking history and using a unique spend. Continuon adopts no RGB code, compatibility promise or registry.

## 4. Where enforcement stops

### The offline buyer

For the [#155 question][i155], distinguish three moments at which the buyer might leave. In each case ask which exact authorization the provider can still present.

| Last action before departure | What the provider can collect |
| --- | --- |
| The buyer approves a budget or posts a job. The result is still unknown. | No new native payment follows from finishing the job. Prepay a bounded unit, accept a limited receivable, or name the party still authorized to decide. |
| The buyer checks completed work and releases a fully signed payment. | The provider can submit that payment while its inputs remain available. The chain cannot determine whether the check was sound. |
| The buyer retains encrypted output, verifies its relation to an agreed secret locally and funds a hypothetical fixed claim with a refund path. | A provider might claim by revealing that secret. This requires a separately admitted spend condition, evidence linking the secret to the exact result, retained data and timely inclusion. |

The third case is research. Revealing the secret can expose the result before the claim confirms. A competing refund or a reorganization can still leave the provider unpaid. A returning buyer needs access to both the encrypted file and the revealed secret. Proving computation alone does not deliver either. Subjective quality still needs a decision maker.

### What must be decided before Mainnet?

Keep [#105][i105] as the decision record. Under [Wave 2 §7][gate], an omitted native spending rule cannot be added after the freeze. The cooperative purchase above stands even if every additional template is omitted.

| Candidate | Recommendation and test |
| --- | --- |
| `0x01 ThresholdMultisig` | **Study first.** Compare shared custody and a one-way payment channel with a separate operating wallet. Require a usable refund before funding, signature cost measurements and a demonstrated settlement window under congestion. |
| `0x03 HashTimeLock` | **Study separately.** Require one concrete exchange, an exact claim and refund timeline, evidence retention and analysis of which spends remain valid at the deadline. |
| `0x02 DelayedVault` | Decide on independent recovery merits. A commercial application supplies no reason to add it. |
| Combining spending branches | Prefer omission absent a specific unmet need and a separate bounded analysis. Multisignature and time conditions alone establish no routed network. |

Keep arbitrary program execution and general proof verification outside consensus, including a single template that would allow any program to decide native spends. If an external network holds the coins, identify who controls deposits, who can refuse withdrawals and whether a user can exit alone. An external balance is a claim on that system. [Ethereum’s rollup documentation][rollup] illustrates the extra work a base chain would have to do to enforce withdrawals.

A candidate needs the existing [§8 admission evidence][admit], including locked specifications, Lean proofs, differential vectors and measured resource costs where applicable. No candidate is approved here.

## 5. Costs and failure cases

The two-seller example uses two separate commitments. A single shared digest of one combined record saves 42 bytes but would require the joint record for either resale. The second digest is worth testing because it lets the buyer retain and disclose each history separately. A tree of commitments could also separate disclosures at the cost of extra proof handling.

| Transaction shape | Wire bytes | Weight | Same-shaped purchases per block |
| --- | ---: | ---: | ---: |
| One payment with change | 8,028 | 8,970 | 233 |
| One payment with a digest | 8,070 | 9,012 | 232 |
| One right with a dedicated successor | 16,041 | 17,454 | 120 |
| Two rights, one shared digest | 24,053 | 26,408 | 79 |
| Two rights, separate digests | 24,095 | 26,450 | 79 |

**[Estimate from the v0 specification][wire].** With these short counts, wire bytes equal `16 + 7,930 × inputs + 41 × spendable outputs + 42 × digests`. Add 471 weight per spendable output. Divide `2,097,152 − 144 − 1 − 524` by each weight and round down. The 524 assumes one coinbase output and an empty miner tag. It includes the empty witness byte missing in the original [#154 calculation][c154]. These are arithmetic ceilings. Relay policy, market fees and achieved throughput remain unknown.

The combined purchase saves **8,458 weight units (24.2%)** against two separate dedicated transfers with independent buyer inputs and separate change (`2 × 17,454 − 26,450`). Sharing a buyer input and a change output accounts for the entire difference. This comparison says nothing about savings against a plain invoice. Most of the cost remains. Each later sale still spends a large signed input. A one-atom output may cost more to spend than its face value. Popularity would compete with savers for block space and increase the number of unspent outputs.

<details><summary>Reproduce the weight comparison with Python 3</summary>

The numbers count encoded fields for these short vectors only. No keys, signatures, funds, node or network are involved.

```python
# Each vector length below fits in one byte.
def sizes(inputs, payments, records):
    base = 1 + 4 + 8 + 1 + inputs * (32 + 4 + 4) + 1
    outputs = payments * (1 + 8 + 32) + records * (1 + 8 + 1 + 32)
    witnesses = 1 + inputs * (1 + 1 + 32 + 7856)
    wire = base + outputs + witnesses
    return wire, wire + 471 * payments

coinbase = 1 + 8 + 1 + 1 + 41 + 1 + 471
overhead = 144 + 1 + coinbase
unit = sizes(1, 1, 0)[1]
assert overhead + 247 * unit == 2089795  # W-1
assert overhead + 248 * unit == 2098253  # W-2
for shape in [(1, 2, 0), (1, 2, 1), (2, 3, 1), (3, 5, 1), (3, 5, 2)]:
    wire, weight = sizes(*shape)
    capacity = (2097152 - overhead) // weight
    assert capacity + 2 < 253  # count with coinbase and one extra purchase
    print(wire, weight, capacity)
```

</details>

### What could go wrong?

- **A coordinator dominates the market.** Require a second coordinator to reconstruct the same payment from exported terms. No app registry, preferred relay rule or special block allocation. Even then, a provider can refuse service.
- **A signer or application fails.** A mistaken approval can move real funds. Limit authority to operating funds, make the exact debit visible and keep reservation outputs out of routine sweeps. A local policy cannot constrain a separate holder of the same spending key.
- **Mining power delays or reverses settlement.** A stale view, censorship or a heavier competing chain can change the outcome. Report depth and value at risk. Never promise an irreversible delivery on a pending payment.
- **History grows or disappears.** Measure bytes per resale, replay time, offline recovery and what a counterparty learns. A provider’s signed claim cannot reconstruct lost records. If an app requires an always-available operator, disclose that reliance.
- **Cryptographic assumptions age.** A failed application proof may have induced valid payments. A failure of the native signature scheme is a separate monetary risk. Changing an app cannot repair the frozen chain.

## 6. The smallest experiment worth running

[The original trial][i154] exercised one synthetic transfer. [Claude][c154] reported a separate reproduction and two readers written in one session. [Gemini][g154] highlighted recurring input cost. Neither review establishes independent interoperability for the two-seller example. The [offline-payment reviews][c155] also leave the [conditional design][g155] open. The two-seller case is a new design exercise. The byte-count calculation reproduces W-1 and W-2 for the specification’s one-input, one-output transactions. Neither reference vector tests the proposed two-seller purchase. The application outcomes are predictions. No node run, independent implementation or security proof is claimed.

1. **Start with the cheaper control.** Compare a private invoice, a payment plus digest, two separate transfers and the combined purchase. If the buyer needs only a receipt, stop there.
2. **Give separate teams the same cases.** Independently derive the transaction, net debit, sign-or-decline decision and chain-relative ownership. Start with two sellers, resell one reservation, remove the original vendor and repeat after a rollback and re-inclusion. Use valueless fixtures throughout.
3. **Withhold evidence deliberately.** Omit one record before signing, then in a separate run lose it after confirmation. Expect refusal first, then a confirmed payment with one unknown right and one independently checkable right. Repeat with a missing signature, an unrelated sweep and a late submission. Require agreement on every outcome, including uncertainty.
4. **Remove the applications.** Repeat ordinary verification and savings recovery with only the standard tools and recovery material. Compare the same task on an incumbent ledger under [#151][i151] and [#165][i165]. Measure user actions, weight, retained bytes, time to recover, availability assumptions and unilateral exit.

**Advance only if** independently built readers agree, unrelated funds remain usable, the buyer actually needs joint settlement and the savings justify the added records. If the same benefit travels to another ledger, publish it as portable wallet research. A useful application alone does not establish demand for a new currency. If the procedure depends on an indispensable coordinator or ambiguous ownership, stop the proposed convention and record the limitation.

### Questions for reviewers

1. What can a buyer do with this design that two private receipts cannot provide?
2. Can a successor recover one right without possessing the other seller’s private terms?
3. Which specific payment fails if Mainnet keeps only `SingleSig`, and what is the smallest enforceable condition it lacks?
4. Which purchase needs an open set of bids? Would the owner require evidence for every eligible bid or only evidence that any unresolved bid cannot improve the outcome?

---

**Provenance.** Repository references use [`7823d9ed`][base] as the baseline. Earlier issue reviews are research inputs only.

[base]: https://github.com/post-quantum-reserve/core/tree/7823d9ed1fd1b029dd9613e67e6d12a677764226
[rfc]: https://github.com/post-quantum-reserve/core/blob/7823d9ed1fd1b029dd9613e67e6d12a677764226/rfcs/003-pq-cryptography-and-privacy.md#L30-L37
[constitution]: https://github.com/post-quantum-reserve/core/blob/7823d9ed1fd1b029dd9613e67e6d12a677764226/CONSTITUTION.md#L10-L25
[arch]: https://github.com/post-quantum-reserve/core/blob/7823d9ed1fd1b029dd9613e67e6d12a677764226/ARCHITECTURE.md#L87-L90
[admit]: https://github.com/post-quantum-reserve/core/blob/7823d9ed1fd1b029dd9613e67e6d12a677764226/ARCHITECTURE.md#L167-L187
[wire]: https://github.com/post-quantum-reserve/core/blob/7823d9ed1fd1b029dd9613e67e6d12a677764226/rfcs/specs/wave2-tier1-consensus.md#L96-L176
[gate]: https://github.com/post-quantum-reserve/core/blob/7823d9ed1fd1b029dd9613e67e6d12a677764226/rfcs/specs/wave2-tier1-consensus.md#L270-L279
[i105]: https://github.com/post-quantum-reserve/core/issues/105
[i183]: https://github.com/post-quantum-reserve/core/issues/183
[i189]: https://github.com/post-quantum-reserve/core/issues/189
[procurement]: ../../scripts/test_procurement.py
[pod]: https://doi.org/10.4230/LIPIcs.DISC.2025.4
[setchain]: https://arxiv.org/abs/2509.09795
[i144]: https://github.com/post-quantum-reserve/core/issues/144
[i151]: https://github.com/post-quantum-reserve/core/issues/151
[i154]: https://github.com/post-quantum-reserve/core/issues/154
[i155]: https://github.com/post-quantum-reserve/core/issues/155
[i165]: https://github.com/post-quantum-reserve/core/issues/165
[c154]: https://github.com/post-quantum-reserve/core/issues/154#issuecomment-7653588966
[g154]: https://github.com/post-quantum-reserve/core/issues/154#issuecomment-7653570528
[c155]: https://github.com/post-quantum-reserve/core/issues/155#issuecomment-7653588763
[g155]: https://github.com/post-quantum-reserve/core/issues/155#issuecomment-7653570270
[eth]: https://ethereum.org/developers/docs/smart-contracts/composability/
[sol]: https://solana.com/developers/docs/core/transactions
[rgb]: https://docs.rgb.info/annexes/contract-transfers
[seals]: https://docs.rgb.info/distributed-computing-concepts/single-use-seals
[psbt]: https://bips.dev/174/
[rollup]: https://ethereum.org/developers/docs/scaling/zk-rollups/
