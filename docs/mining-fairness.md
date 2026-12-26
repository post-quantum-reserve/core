# Mining fairness pledge

Pre-launch: no coin exists yet. CTN will have no premine, so mining is the only way new coins are created. A faster miner kept secret by the people who build Continuon would work like a hidden premine. This page says what maintainers commit to so that does not happen.

A maintainer is anyone who can merge changes into this repository.

## What maintainers commit to

1. **No private miner.** Maintainers will not mine CTN with a miner, kernel, design or speed-up that is not already available to the public. This project's own work counts as available once it is published here under `MIT OR Apache-2.0`. Hardware counts as available when anyone can buy it, and maintainers buy it on the same terms as other customers.
2. **No private advantage for others.** Maintainers will not sell, lend or privately share an unpublished miner, design or speed-up, or give anyone early notice of one. Item 3 has the one exception, for security fixes.
3. **Publish speed-ups promptly.** A maintainer who finds or receives a material mining speed-up publishes it within 14 days, and in any case before the launch parameters are frozen. One found after that freeze is published within 14 days or before the first block, whichever comes first.
   - After launch, if the speed-up comes from a flaw that a software release can fix, the timing in [`SECURITY.md`](../SECURITY.md#what-happens-to-a-private-report) applies instead, and maintainers share it only to prepare and review the fix. Any other speed-up follows the 14 days, even if it was reported privately.
   - If a third party's confidentiality terms prevent publication, the maintainer declines the information or does not mine while they hold it.
4. **Disclose hardware dealings.** Maintainers will disclose any agreement, payment, investment or reserved hardware they have with a company that designs or makes dedicated CTN mining chips within 14 days, and before launch in any case. They will not accept terms that hide the relationship. Buying a product on general sale at its public price does not need disclosure. A reservation or pre-order still does.
5. **Ship a public miner.** Before Mainnet, the project will publish an open GPU miner with measured speeds on named cards, and an open FPGA design with its speed and power measured on a named card ([#95](https://github.com/post-quantum-reserve/core/issues/95)). It will list any known speed-up that the GPU miner does not yet use.

Maintainers may mine after launch, with public software and on the same terms as everyone else.

## Where things stand

The [reference GPU kernel](../hardware/gpu/README.md) is not a full miner, and its speed has not been measured on a graphics card. Its README lists the speed-ups it still lacks. The [open FPGA design](../hardware/fpga/README.md) has only run in simulators, and has not been measured on a card. The open chip design in #95 is not built.

## What this does not do

This is a public promise, not a consensus rule. The network cannot tell who mined a block or with what, so nobody can prove from the chain that the pledge was kept. It also binds only maintainers: an outside company can still build a private chip. That risk is described in the [threat model](./threat-model.md).

Disclosures under item 4 will be listed here. None have been recorded yet.
