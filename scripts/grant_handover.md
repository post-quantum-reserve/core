# How much may a replacement agent receive?

Research for #183, #105, #165 and #156 under the
[Wave 2 draft](../rfcs/specs/wave2-tier1-consensus.md). Keep Testnet v0
SingleSig unchanged. A handover needs separate answers for the selected
history, private authority and unpaid obligations.

Run `python3 scripts/test_grant_handover.py -v` with Python 3.10+ and OpenSSL
3.5+ supporting both SLH-DSA variants. Standard script discovery runs the
four portable tests and skips signing. The direct run uses the existing
[wallet harness](../tools/wallet-latency/wallet_latency.py) with disposable
keys. No real funds, node, relay, mining or finality are involved.

## Scheduled releases from one mature 50-unit input

Each payment costs one unit. Once base transactions are fixed, references
exclude witnesses. Sign C, B, A, the purchase and the alternative in that
order, separately under SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s. Check the
public key commitment and signature on each. The harness returns pending.
A separate one-input bookkeeping model applies the following heights.

| Payment | Chosen height | Outputs |
|---|---:|---|
| A | 1,000 | 20 agent, 29 owner |
| Purchase from A | 1,001 | 17 seller, 2 agent |
| B from A's owner output | 1,360 | 20 agent, 8 owner |
| C from B's owner output | 1,720 | 7 agent |
| Owner alternative to B | 1,360 | 28 replacement |

B and C require 360 blocks of relative age. The test checks both earliest
heights and one block earlier. Changing A's distribution to 19 and 30
invalidates the original references. The two possible orderings give these
balances on the selected history.

| Outcome | Seller | Old agent | Replacement | Fees | Total |
|---|---:|---:|---:|---:|---:|
| B then C | 17 | 29 | 0 | 4 | 50 |
| Owner alternative first | 17 | 2 | 28 | 3 | 50 |

The owner has no guaranteed priority. Even a successful replacement leaves
the old agent's 2 spendable. Future releases can accumulate. The separate
5-per-360 model in #180 measures a different hypothetical rule. For a hard
limit count all outstanding authority, including pre-signed releases and
fees, before allocating more. A grant of 18 already isolated can cover a
17-unit invoice and a one-unit payment fee. Its funding fee, if any, is extra.

## Reconstructing authority

In a separate history a payment directly spends 50 into 17 for the seller,
32 in change and a fee of 1. The same public bytes are consistent with
different people holding the signing material. With independently established
owner-only control, no other releases and a one-unit replacement fee, the
net ceiling is 31. Reserving another 9 lowers it to 22. With uncertain
control, shared control or an incomplete obligations record, withhold a
new grant. A valid signature cannot establish sole possession.

A human trial should give two maintainers the same public history and
different private records. Remove the original wallet and provider. Ask
each to reconstruct the selected output, identify outstanding authority and
give a ceiling or decline. Repeat after replacing the parent. Record any
unsafe authorization separately from unnecessary refusals. No human trial
has yet been performed here.

## Two-family comparison

Assume two devices in each of two hypothetical independent families. Count
accepted subsets at each size. The two SLH-DSA fixture variants above make
no claim to this independence.

| Policy | 2 of 4 available | 3 of 4 available | 4 available |
|---|---:|---:|---:|
| Fixed A1 and B1 | 1/6 | 2/4 | 1/1 |
| Any three | 0/6 | 4/4 | 1/1 |
| Any A and any B | 4/6 | 4/4 | 1/1 |

All three reject a single surviving family. Device redundancy can improve
availability within families. Losing an entire family still prevents spending.
Counts describe sets, without any probability model or assumption that old
evidence can substitute for a missing signer.
