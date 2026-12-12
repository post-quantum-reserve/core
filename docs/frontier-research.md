# What could change PQR’s design decisions?

Research notes, 12 December 2026 · [Baseline e64e8b9](https://github.com/post-quantum-reserve/core/tree/e64e8b9805d1382f37cc91be413afe77da046a07) · Pre-launch: no coin exists yet.

Start with **what an heir can establish**. A missing authorization rule could matter before Mainnet freeze. Optional sync tooling and service economics can be studied independently. None of these studies changes the [Testnet v0 target](../rfcs/specs/wave2-tier1-consensus.md), adds a release gate or reopens the [closed comparisons](comparative-chain-canvass.md). The observations below are source readings and arithmetic. External implementations have not been independently reproduced here.

## 1. What survives a wallet vendor or a signature scheme?

[Study #156](https://github.com/post-quantum-reserve/core/issues/156) feeds [the century exercise](https://github.com/post-quantum-reserve/core/pull/131) and [wallet reconstruction](https://github.com/post-quantum-reserve/core/issues/144). The [Bitcoin demonstration](https://github.com/Roasbeef/bip32-pq-zkp) proves knowledge of a derivation leading to a specific Taproot output. Its proposed use for recovery relies on Bitcoin adopting a different authorization rule. It supplies no derivation standard or alternative spend path for PQR.

First pass under [Wave 2 §§4.2–4.4](../rfcs/specs/wave2-tier1-consensus.md), assuming an otherwise valid transaction and independently replayed history. These are predictions for synthetic cases, pending independent reconstruction.

| Surviving material | What can be established | What remains unresolved |
| --- | --- | --- |
| Public inventory including an exact output reference | Locate the output and check its status against the selected history | Possession of the signing capability |
| A verified derivation statement linked to the output, with no usable signer | The relation specified in that statement | Whether anyone can authorize a spend under the original rule |
| A functioning signer matching the committed scheme and key | A valid transaction signature can satisfy the authorization check without a seed history | Legal succession and exclusive control |
| Two plausible claimants after confidence in the selected scheme falls | Each proposed spend can be evaluated under the frozen rules | The rule cannot reconstruct which person originally held the wallet |

The two Testnet schemes are alternatives **across outputs**. One output binds one scheme and key. A wallet dropping support differs from confidence in a scheme collapsing. In the latter case a valid signature may have lost its evidentiary value. For each scenario score discovery, derivation, protocol authorization and exclusivity separately. Record unknowns. Only take a concrete missing condition to [#105](https://github.com/post-quantum-reserve/core/issues/105) if changing backup practices cannot address it.

## 2. How much can an optional receipt save?

[Study #157](https://github.com/post-quantum-reserve/core/issues/157) concerns [#103 Stage 1](https://github.com/post-quantum-reserve/core/pull/103) and [#104](https://github.com/post-quantum-reserve/core/issues/104). Three frequently compared proofs have different jobs.

| Reference | What the source describes | What a PQR comparison must add |
| --- | --- | --- |
| [Bitcoin state proof, November 2026](https://delvingbitcoin.org/t/a-stark-proof-of-bitcoins-utxo-set-at-block-972-500-with-circuits-proven-in-lean/3070) | Headers from genesis, state replay from a pinned snapshot at 935,000 through 972,500, with scripts and signatures omitted | Separate initial trust, state access, signatures, contextual rules and tip selection |
| [Ethereum PQ devnets](https://pq.ethereum.org/plan/) | Aggregating hash-based XMSS validator attestations | Measure the different messages, keys and both PQR SLH-DSA schemes |
| [Bitcoin block-wide aggregation proposal](https://delvingbitcoin.org/t/block-wide-signature-aggregation-via-snarks/2875) | Compact evidence about transaction signatures | Specify exactly which witness bytes are covered and how they bind to the selected PQR header |

### Reproduce the first estimate

Run from the repository root with Python 3.9+ and the standard library.

```sh
python3 -m unittest discover -s tools/research -v
python3 tools/research/receipt_bytes.py --receipt-bytes 200000
```

[Estimate] Assume the same starting state. Keep every block byte except the 7,856-byte signature fields, including the public keys, scheme identifiers and witness counts. Add **R** bytes per block for all incremental receipt data, public inputs and framing. Exclude shared transport overhead. For **n** signatures the initial saving is **7,856 × n − R**. Nothing here constructs a receipt or establishes that a particular size is attainable.

At an illustrative **200,000 bytes**, at least 26 signatures are needed to save any initial bytes. The example uses a constant size to isolate the effect of block composition. Actual proof sizes can depend on the workload.

| Case | Signatures | Raw bytes | Initial bytes with receipt | Initial saving | Total after fetching omitted signatures |
| --- | ---: | ---: | ---: | ---: | ---: |
| One ordinary spend | 1 | 8,185 | 200,329 | −192,144 | 208,185 |
| W-1 | 247 | 1,972,987 | 232,555 | 1,740,432 | 2,172,987 |
| 233 spends with change, both schemes represented | 233 | 1,870,722 | 240,274 | 1,630,448 | 2,070,722 |
| W-3 | 3 | 190,012 | 366,444 | −176,432 | 390,012 |

W-1 and W-3 are both near the weight limit in Wave 2 §4.5. Output creation dominates W-3. W-2 exceeds the limit and is excluded. The derived rows use a 144-byte header, one count byte and a 53-byte coinbase, plus 7,987 or 8,028 bytes per spend from [Architecture §4.3](../ARCHITECTURE.md). The mixed case assumes one total receipt budget across both schemes.

If the client later fetches all omitted signatures once, total bytes equal raw bytes plus R. If it refetches a whole block, add the whole block to the initial download. A relay that requires raw witnesses before acceptance should report when those bytes arrive. A client that relies on proof soundness instead must disclose that assumption. These quantities say nothing about L1 throughput.

**Next experiment.** Compare time to a provisional answer and time to independent raw replay on the same pinned data. Record missing receipts, retries, CPU, memory and archive availability. Only a measured improvement for a named user at a stated assurance level justifies further engineering. Delegate backend comparisons to #104 Q2.

## 3. Would a customer pay without issuance?

[Study #158](https://github.com/post-quantum-reserve/core/issues/158) separates three questions.

1. **Can the work be verified?** [Arbitrary matrix multiplication](https://eprint.iacr.org/2025/685.pdf) and [Pearl’s FP8 design](https://pearlresearch.ai/Pearl_Whitepaper.pdf) have different numerical assumptions. Pearl describes bit-exact verification for a specified computation. Check the supported hardware and cost before generalizing.
2. **Who pays?** [Together AI](https://www.together.ai/blog/together-ai-partners-with-pearl-research-labs) attributes its launch discount to anticipated token emissions. A listed endpoint supplies no denominator for the fraction of work bought by recurring external customers.
3. **What does economic theory establish?** [Pass §§2–7](https://arxiv.org/html/2606.06700v1) models competitive entry and price adjustment. The paper challenges the inference that useful output alone makes competing work cheap. Section 7 also considers heterogeneous costs. Concentrated access to capacity and slow adjustment need separate evidence. Preserve [the existing PoW decision](../ARCHITECTURE.md) while testing these claims.

For matched windows and quality, report customer revenue net of discounts less attributable service costs per delivered unit. Add realized token proceeds separately. Show how overhead changes with mining disabled. The same observed sales with token revenue removed give an accounting sensitivity. Actual willingness to pay at a different price needs separate observations. **Current result — insufficient matched data.** Seek repeat volumes, realized prices, utilization and costs at equal service levels before inferring durable margins. Carry a successful service to [#151](https://github.com/post-quantum-reserve/core/issues/151) for comparison with an incumbent payment asset.

## 4. Where to take the remaining ideas

| Project or proposal | Next observation that would matter |
| --- | --- |
| [x402](https://www.coinbase.com/en-gb/developer-platform/discover/launches/x402), [AP2](https://cloud.google.com/blog/products/ai-machine-learning/announcing-agents-to-payments-ap2-protocol), [MPP](https://mpp.dev/blog/sessions-improved) | For [#155](https://github.com/post-quantum-reserve/core/issues/155), identify the last authorization that actually releases funds if a buyer disappears. Compare identical tasks on an incumbent rail under #151. |
| [BitVM3](https://bitvm.org/bitvm3.pdf) and [a STARK bridge study](https://delvingbitcoin.org/t/toward-efficient-post-quantum-bitcoin-bridges/3079) | Under #155 identify which setup, contest window, data and enforcement conditions the example needs. For [#154](https://github.com/post-quantum-reserve/core/issues/154) test whether the buyer still obtains the record. |
| [Tachyon](https://seanbowe.com/blog/tachyaction-at-a-distance/), [ERC-7984](https://eips.ethereum.org/EIPS/eip-7984) and [Zama](https://docs.zama.org/protocol/zama-protocol-litepaper) | Under #144 R3 record what disappears with the delivery service, data store or decryption parties. Keep private applications external. |
| [Bittensor subnet emissions](https://www.bittensor.com/docs/concepts/emissions) | Compare a voluntary funding experiment only if it reports external service demand independently of rewards. Market-directed issuance conflicts with PQR’s [pure PoW policy](../CONSTITUTION.md). |
| [Quantum one-shot signatures](https://arxiv.org/abs/2510.10899) and [circuit study](https://arxiv.org/abs/2606.23612) | Revisit for #156 when a complete demonstrator accounts for the outstanding obfuscation requirements and custody over time. A consumed signing state raises a distinct backup question. |

## Recording a result

Use the linked issue. Give the date, source revision, claim tested, closest alternative, inputs and units, missing evidence, independent reproduction status, result and one observation that would change it. Ask a fresh reviewer to check the strongest alternative before recommending a change. Close with a supported use, a reason to stop, or the missing observation. Reopen on new evidence. Keep open questions separate from [the comparative register’s](comparative-chain-canvass.md) completed audits.
