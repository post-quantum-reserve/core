# What could change Continuon’s design decisions?

Research notes, 12 December 2026 · [Baseline e64e8b9](https://github.com/continuon-org/core/tree/e64e8b9805d1382f37cc91be413afe77da046a07) · Pre-launch: no coin exists yet.

Start with **what an heir can establish**. A missing authorization rule could matter before Mainnet freeze. Optional sync tooling and service economics can be studied independently. None of these studies changes the [Testnet v0 target](../rfcs/specs/wave2-tier1-consensus.md), adds a release gate or reopens the [closed comparisons](comparative-chain-canvass.md). The observations below are source readings and arithmetic. External implementations have not been independently reproduced here.

## 1. What survives a wallet vendor or a signature scheme?

[Study #156](https://github.com/post-quantum-reserve/core/issues/156) feeds [the century exercise](https://github.com/post-quantum-reserve/core/pull/131) and [wallet reconstruction](https://github.com/post-quantum-reserve/core/issues/144). The [Bitcoin demonstration](https://github.com/Roasbeef/bip32-pq-zkp) proves knowledge of a derivation leading to a specific Taproot output. Its proposed use for recovery relies on Bitcoin adopting a different authorization rule. It supplies no derivation standard or alternative spend path for Continuon.

First pass under [Wave 2 §§4.2–4.4](../rfcs/specs/wave2-tier1-consensus.md), assuming an otherwise valid transaction and independently replayed history. These are predictions for synthetic cases, pending independent reconstruction.

| Surviving material | Ordinary operation | Original wallet format unsupported | Scheme reliability disputed |
| --- | --- | --- | --- |
| Public inventory with exact output reference | Locate and check status only | Same if the reference remains readable, otherwise discovery is unknown | History can still locate the output but cannot identify the holder |
| Verified derivation statement without a signer | Establish the stated relation only | Requires a surviving statement format and verifier | Reassess the proof’s own assumptions separately from the signature scheme |
| Working signer matching the committed key and scheme | Can authorize a valid spend | Requires independent reconstruction of the transaction and signing context | A signature can still pass the frozen check while losing evidentiary value |
| Two plausible claimants | Evaluate each candidate spend independently. Ownership is unresolved | Evaluate only reconstructible candidates. Missing records cannot settle priority | Even two valid signatures cannot establish who originally controlled the wallet |

A seed derivation proof does not establish a unique claimant. Two people can hold the same seed. Even a unique derivation path would leave that ambiguity intact.

This agrees with the [#131 heir and incomplete-archive cases](https://github.com/post-quantum-reserve/core/blob/caa290c/rfcs/proposals/003-century-custody.md) and #144 R3 on scoring watch-only discovery separately from signing. Add a distinct derivation result so a successor can pass discovery but fail to reproduce the derivation. Keep #156 open until independent teams replay the same synthetic fixtures and compare all four scores.

The two Testnet schemes are alternatives **across outputs**. One output binds one scheme and key. A wallet dropping support differs from confidence in a scheme collapsing. In the latter case a valid signature may have lost its evidentiary value. For each scenario score discovery, derivation, protocol authorization and exclusivity separately. Record unknowns. Only take a concrete missing condition to [#105](https://github.com/post-quantum-reserve/core/issues/105) if changing backup practices cannot address it.

## 2. How much can an optional receipt save?

[Study #157](https://github.com/post-quantum-reserve/core/issues/157) concerns [#103 Stage 1](https://github.com/post-quantum-reserve/core/pull/103) and [#104](https://github.com/post-quantum-reserve/core/issues/104). Three frequently compared proofs have different jobs.

| Reference | What the source describes | What a Continuon comparison must add |
| --- | --- | --- |
| [Bitcoin state proof, November 2026](https://delvingbitcoin.org/t/a-stark-proof-of-bitcoins-utxo-set-at-block-972-500-with-circuits-proven-in-lean/3070) | Headers from genesis, state replay from a pinned snapshot at 935,000 through 972,500, with scripts and signatures omitted | Separate initial trust, state access, signatures, contextual rules and tip selection |
| [Ethereum PQ devnets](https://pq.ethereum.org/plan/) | Aggregating hash-based XMSS validator attestations | Measure the different messages, keys and both Continuon SLH-DSA schemes |
| [Bitcoin block-wide aggregation proposal](https://delvingbitcoin.org/t/block-wide-signature-aggregation-via-snarks/2875) | Compact evidence about transaction signatures | Specify exactly which witness bytes are covered and how they bind to the selected Continuon header |

### Reproduce the first estimate

Run from the repository root with Python 3.9+ and the standard library.

```sh
python3 -m unittest discover -s tools/research -v
python3 tools/research/receipt_bytes.py --receipt-bytes 200000
```

[Estimate] Assume the same starting state. Keep every block byte except the 7,856-byte signature fields, including the public keys, scheme identifiers and witness counts. Add **R** bytes per block for all incremental receipt data, public inputs and framing. Exclude shared transport overhead. For **n** signatures the initial saving is **7,856 × n − R**. Nothing here constructs a receipt or establishes that a particular size is attainable.

At an illustrative **200,000 bytes**, at least 26 signatures are needed to save any initial bytes. The example uses a constant size to isolate the effect of block composition. Actual proof sizes can depend on the workload.

| Case | Signatures | Raw bytes | Initial bytes with receipt | Initial saving | Total after fetching omitted signatures | Total after whole-block refetch |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| One ordinary spend | 1 | 8,185 | 200,329 | −192,144 | 208,185 | 208,514 |
| W-1 | 247 | 1,972,987 | 232,555 | 1,740,432 | 2,172,987 | 2,205,542 |
| 233 spends with change, both schemes represented | 233 | 1,870,722 | 240,274 | 1,630,448 | 2,070,722 | 2,110,996 |
| W-3 | 3 | 190,012 | 366,444 | −176,432 | 390,012 | 556,456 |

W-1 and W-3 are both near the weight limit in Wave 2 §4.5. Output creation dominates W-3. W-2 exceeds the limit and is excluded. The derived rows use a 144-byte header, one count byte and a 53-byte coinbase, plus 7,987 or 8,028 bytes per spend from [Architecture §4.3](../ARCHITECTURE.md). The mixed case assumes one total receipt budget across both schemes.

**What the byte count leaves unproved.** Omitting even one 7,856-byte signature prevents raw recomputation of its transaction’s `wtxid` and therefore the header’s `witness_commitment_root` from the retained bytes alone. For equivalent witness binding, the receipt must prove that the same omitted witnesses both reconstruct the selected header’s ordered commitment (including transaction count) and verify against the correct `0x20` signing preimages. Derive `amounts_digest` and `locking_digests_digest` from the verified `UtxoIndex` at each spend. The calculator establishes neither this predicate nor data availability.

If the client later fetches all omitted signatures once, total bytes equal raw bytes plus R. If it refetches a whole block, add the whole block to the initial download. A relay that requires raw witnesses before acceptance should report when those bytes arrive. A client that relies on proof soundness instead must disclose that assumption. These quantities say nothing about L1 throughput.

**Next experiment.** Compare time to a provisional answer and time to independent raw replay on the same pinned data. Record missing receipts, retries, CPU, memory and archive availability. Only a measured improvement for a named user at a stated assurance level justifies further engineering. Delegate backend comparisons to #104 Q2.

## 3. Would a customer pay without issuance?

[Study #158](https://github.com/post-quantum-reserve/core/issues/158) separates three questions.

1. **Can the work be verified?** [Arbitrary matrix multiplication](https://eprint.iacr.org/2025/685.pdf) and [Pearl’s FP8 design](https://pearlresearch.ai/Pearl_Whitepaper.pdf) have different numerical assumptions. Pearl describes bit-exact verification for a specified computation. Check the supported hardware and cost before generalizing.
2. **Who pays?** [Together AI](https://www.together.ai/blog/together-ai-partners-with-pearl-research-labs) attributes its launch discount to anticipated token emissions. A listed endpoint supplies no denominator for the fraction of work bought by recurring external customers.
3. **What does economic theory establish?** [Pass §§2–7](https://arxiv.org/html/2606.06700v1) models competitive entry and price adjustment. The paper challenges the inference that useful output alone makes competing work cheap. Section 7 also considers heterogeneous costs. Concentrated access to capacity and slow adjustment need separate evidence. Preserve [the existing PoW decision](../ARCHITECTURE.md) while testing these claims.

### Evidence available on 13 December 2026

| Source and date | Unit or comparison | Missing evidence |
| --- | --- | --- |
| [ePrint 2025/685, first recorded 15 April 2025](https://opencryptology.org/2025/685) | Matrix product under the paper’s assumptions | Delivered jobs, service quality and paying customers |
| Pearl FP8 design (revision date unconfirmed) and [Together AI, 15 May 2026](https://www.together.ai/blog/together-ai-partners-with-pearl-research-labs) | Compute workload versus advertised endpoint discount | Paid units by repeat customer, realized invoices, subsidy per unit and hardware costs |
| [Pass v1, 4 June 2026](https://arxiv.org/abs/2606.06700v1) | Modeled equilibrium with competitive entry | Observed utilization, adjustment time and cost dispersion |

The smallest useful release would pair two billing periods for the same anonymized customer cohort, model, hardware and service level, with mining on and off. Report accepted input and output tokens separately, USD billed net of discounts, USD operating costs, GPU-hours available and used, and realized USD rewards. Compare USD per million accepted output tokens at fixed input mix. Without repeat purchases at an unsubsidized price, leave willingness to pay unknown.

For matched windows and quality, report customer revenue net of discounts less attributable service costs per delivered unit. Add realized token proceeds separately. Show how overhead changes with mining disabled. The same observed sales with token revenue removed give an accounting sensitivity. Actual willingness to pay at a different price needs separate observations. **Current result — insufficient matched data.** Seek repeat volumes, realized prices, utilization and costs at equal service levels before inferring durable margins. Carry a successful service to [#151](https://github.com/post-quantum-reserve/core/issues/151) for comparison with an incumbent payment asset.

## 4. Where to take the remaining ideas

| Project or proposal | Next observation that would matter |
| --- | --- |
| [x402](https://www.coinbase.com/en-gb/developer-platform/discover/launches/x402), [AP2](https://cloud.google.com/blog/products/ai-machine-learning/announcing-agents-to-payments-ap2-protocol), [MPP](https://mpp.dev/blog/sessions-improved) | For [#155](https://github.com/post-quantum-reserve/core/issues/155), identify the last authorization that actually releases funds if a buyer disappears. Compare identical tasks on an incumbent rail under #151. |
| [BitVM3](https://bitvm.org/bitvm3.pdf) and [a STARK bridge study](https://delvingbitcoin.org/t/toward-efficient-post-quantum-bitcoin-bridges/3079) | Under #155 identify which setup, contest window, data and enforcement conditions the example needs. For [#154](https://github.com/post-quantum-reserve/core/issues/154) test whether the buyer still obtains the record. |
| [Tachyon](https://seanbowe.com/blog/tachyaction-at-a-distance/), [ERC-7984](https://eips.ethereum.org/EIPS/eip-7984) and [Zama](https://docs.zama.org/protocol/zama-protocol-litepaper) | Under #144 R3 record what disappears with the delivery service, data store or decryption parties. Keep private applications external. |
| [Bittensor subnet emissions](https://www.bittensor.com/docs/concepts/emissions) | Compare a voluntary funding experiment only if it reports external service demand independently of rewards. Market-directed issuance conflicts with Continuon’s [pure PoW policy](../CONSTITUTION.md). |
| [Quantum one-shot signatures](https://arxiv.org/abs/2510.10899) and [circuit study](https://arxiv.org/abs/2606.23612) | Revisit for #156 when a complete demonstrator accounts for the outstanding obfuscation requirements and custody over time. A consumed signing state raises a distinct backup question. |

## Recording a result

Use the linked issue. Give the date, source revision, claim tested, closest alternative, inputs and units, missing evidence, independent reproduction status, result and one observation that would change it. Ask a fresh reviewer to check the strongest alternative before recommending a change. Close with a supported use, a reason to stop, or the missing observation. Reopen on new evidence. Keep open questions separate from [the comparative register’s](comparative-chain-canvass.md) completed audits.
