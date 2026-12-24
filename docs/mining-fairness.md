# Mining fairness pledge

Pre-launch: no coin exists yet. PQR will have no premine, so mining is the only way anyone gets coins. A faster miner kept secret by the people who build PQR would work like a hidden premine. This page says what maintainers commit to so that does not happen.

A maintainer is anyone who can merge changes into this repository.

## What maintainers commit to

1. **Publish before use.** Maintainers will not mine PQR with any miner, kernel, FPGA design, chip design or speed-up that is not already public under this repository's licences.
2. **No private advantage for others.** Maintainers will not sell, lend or privately share such work, or give anyone early notice of it.
3. **Publish speed-ups promptly.** A maintainer who finds or receives a material mining speed-up publishes it before Mainnet launches, or within 14 days if it is found later. If a third party's confidentiality terms prevent that, the maintainer declines the information or does not mine while they hold it.
4. **Disclose hardware dealings.** Maintainers will disclose any agreement, payment, investment or reserved hardware they have with a maker of PQR mining chips within 14 days, and before launch in any case. They will not accept terms that hide the relationship.
5. **Ship a tuned public miner.** Before Mainnet, the project will publish a GPU miner with the known speed-ups applied and measured results on named cards ([#95](https://github.com/post-quantum-reserve/core/issues/95)).

Maintainers may mine after launch, with public software and on the same terms as everyone else.

## Where things stand

The [reference GPU kernel](../hardware/gpu/README.md) is not a full miner, and its speed has not been measured on a graphics card. Its README lists the speed-ups it still lacks. The open chip and FPGA designs in #95 are not built.

## What this does not do

This is a public promise, not a consensus rule. The network cannot tell who mined a block or with what, so nobody can prove from the chain that the pledge was kept. It also binds only maintainers: an outside company can still build a private chip. That risk is described in the [threat model](./threat-model.md).

Disclosures under item 4 will be listed here. None have been recorded yet.
