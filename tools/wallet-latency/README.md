# How quickly can the recipient see a pending payment?

Research for [#161](https://github.com/post-quantum-reserve/core/issues/161), [#162](https://github.com/post-quantum-reserve/core/issues/162) and [#163](https://github.com/post-quantum-reserve/core/issues/163). Pre-launch: no coin exists yet.

**Start with a subscription to the recipient’s own node.** Measure it before adding an optional direct route to a live payment request. A direct route could save time where node delivery is slow. Its extra upload can also cost time and reveal counterparties. Plain addresses must keep working without it.

The proposed clock starts at final authorization and ends at the first correctly labelled **pending** amount on the recipient’s screen. This experiment measures the computational part of that clock. It models the delivery and display steps. It does not change [Wave 2 v5.3](../../rfcs/specs/wave2-tier1-consensus.md), the 120-second target or the recipient’s confirmation policy.

## Results

**Parallel signing made the biggest difference for multiple inputs in this sample.** With four SHA2 inputs, the modeled median on a warm route fell from 1,450.5 to 539.5 ms. With a single SHAKE input the warm route missed one second in 10 of 16 trials. A universal sub-second claim would be premature.

Each digit represents one input. 1 selects SHA2-128s, 2 selects SHAKE-128s. The compute column gives the measured median of paired sender and recipient time. Remaining columns replay the same 16 samples per row with fixed hypothetical delays. All times are in ms. The count is strictly below 1,000 ms on the warm route. With this small sample the nearest-rank p95 equals the maximum.

| Inputs | Workers | Compute | Node only | Warm | Warm p95 | Near | Unavailable | Lookup | Slow link | Warm under 1 s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 308.1 | 694.5 | 450.9 | 474.2 | 370.9 | 700.9 | 700.9 | 566.5 | 16/16 |
| 2 | 1 | 864.5 | 1250.9 | 1007.4 | 1056.5 | 927.4 | 1257.4 | 1257.4 | 1123.0 | 6/16 |
| 11 | 1 | 619.0 | 1011.7 | 774.5 | 787.7 | 694.5 | 1024.5 | 1024.5 | 1004.3 | 16/16 |
| 11 | 2 | 324.1 | 716.9 | 479.7 | 509.9 | 399.7 | 729.7 | 729.7 | 709.5 | 16/16 |
| 12 | 1 | 1175.4 | 1568.1 | 1330.9 | 1427.3 | 1250.9 | 1580.9 | 1580.9 | 1560.7 | 0/16 |
| 12 | 2 | 892.1 | 1284.9 | 1047.7 | 1122.8 | 967.7 | 1297.7 | 1297.7 | 1277.5 | 1/16 |
| 22 | 1 | 1718.1 | 2110.8 | 1873.6 | 1945.8 | 1793.6 | 2123.6 | 2123.6 | 2103.4 | 0/16 |
| 22 | 2 | 871.8 | 1264.6 | 1027.3 | 1092.1 | 947.3 | 1277.3 | 1277.3 | 1257.1 | 2/16 |
| 1111 | 1 | 1269.6 | 1675.0 | 1450.5 | 1489.0 | 1370.5 | 1700.5 | 1700.5 | 1908.6 | 0/16 |
| 1111 | 4 | 358.6 | 764.1 | 539.5 | 574.3 | 459.5 | 789.5 | 789.5 | 997.7 | 16/16 |

All timings except warm p95 are medians. Two uploads of 31,818 bytes at 1 Mbps cost 509.1 ms before delivery or verification. The four-input comparison isolates worker count with SHA2 fixed. The dataset has no four-input SHAKE or mixed trials. Measure `1122` and `2222` separately before extrapolating.

**Separate message benchmark.** In 12 measurements per variant, median SHA2 signing took 299.9 ms for 128s and 18.8 ms for 128f. SHAKE took 830.2 and 42.5 ms respectively. These CLI timings include process and file overhead. The fast signatures used 17,088 bytes instead of 7,856. There is no v0 payment result for 128f.

The next decision is whether parallel execution on actual devices meets the target using existing formats. If so, the larger variants may offer little additional user benefit for their lifetime cost.

## Reproduce

Run from this directory. Replay needs Python 3.10+ only. New measurements and the integration tests also need an OpenSSL CLI with SLH-DSA support (tested with 3.5.10). No network connection, wallet, funds, configuration or external Python package is needed.

```sh
python3 delivery.py measurements.csv
python3 delivery.py measurements.csv --custom --node-ms 150 --direct-ms 80 --mbps 5
python3 -m unittest discover -v
python3 wallet_latency.py --samples 16 --profiles 1 2 11 12 22 1111 > local.csv
python3 delivery.py local.csv
python3 compare_sign.py --samples 12 > local-signatures.csv
```

### Measured

- [Sender and recipient fixtures](wallet_latency.py) use two roles in one process. The sender has disposable signing keys. The recipient checks the byte-for-byte expected payment and witness count, binds each public key to its synthetic previous output and verifies each actual signature. This deliberately narrow fixture knows the expected change and input history in advance. It is unsuitable for accepting arbitrary network data. No external parser, node, transport, real UTXO lookup or independent implementation is exercised.
- The transfer spends 10,000 synthetic atoms per input, pays 6,000 to the recipient, returns change and leaves 100 for the fee. A 36-byte outpoint includes its output index. The two-output transaction occupies 98 + 7,930 × input count bytes. The tests check the published S-1 message in §4.4.1, input reference width, transaction sizes, recipient match and signature verification.
- [Raw wallet samples](measurements.csv) use one key per scheme and input position, with new synthetic outpoints each trial. Key generation, worker creation and preparation of the unsigned intent precede the clock. Sender time includes message construction, signing and serialization. Recipient time includes checking against the fixture, reconstructing messages and verifying serially. Both include OpenSSL process startup and temporary file I/O. With multiple workers each input can sign concurrently. A hardware signer may serialize requests instead.
- [Separate signing comparison](compare_sign.py) records [raw timings](signatures.csv) for [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) on synthetic 32-byte messages. The fast variants never enter the transaction fixture. Existing outputs bind a particular scheme and public key. Timing differences alone cannot justify a new format, weight or fee policy.
- Timings are host-specific wall times on a virtualized AMD EPYC 9V74, OpenSSL 3.5.10. Each configuration discards one warm-up. Runs are sequential across configurations with no resource isolation. A failed cryptographic operation aborts the run. No device population, load distribution, reliability estimate or security proof is implied.

### Modeled

[Delivery model](delivery.py) adds both measured intervals, one sender bottleneck upload per copy, the earlier available route delay, any extra input lookup and 30 ms for display. Upload time in ms = copies × bytes × 0.008 / Mbps. This conservatively charges both uploads in full before either arrives. Actual uploads may overlap or contend differently. It abstracts the node path into one delay, including all work after the uploader up to recipient delivery. The synthetic receiver always does its own checks.

| Scenario | Node ms | Direct ms | Upload copies | Mbps | Additional lookup ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| node | 350 | absent | 1 | 10 | 0 |
| warm | 350 | 100 | 2 | 10 | 0 |
| near | 350 | 20 | 2 | 10 | 0 |
| unavailable | 350 | no arrival | 2 | 10 | 0 |
| lookup | 350 | 100 | 2 | 10 | 250 |
| slow-link | 350 | 100 | 2 | 1 | 0 |

All delays are illustrative. The unavailable case pays for an attempted extra upload and never waits on its response. For an 8,028-byte transfer at 10 Mbps, a second upload costs 6.42 ms. In this model the direct path helps only when it beats the node path by more than that overhead. The difference between 350 and 100 ms is a scenario choice. Measure it on the same physical endpoints before selecting a transport.

## What the screen can say

[Receipt experiment](receipt.py) takes a reconciled snapshot of one invoice. It keeps a single pending label for both delivery paths. A node observer can learn the transaction from the sender or the receiving wallet. Counting those reports cannot establish independent finality. Missing checks, stale history, eviction, conflicts and chain changes have separate display cases. An evicted payment with positive confirmations needs rechecking. “included (k)” describes the local tip only. Settlement still depends on the recipient’s confirmation and work policy. The example has no balance, automatic fulfillment or settlement logic. It assumes an upstream observer reconciles events and does not implement that observer.

## What would change the recommendation?

1. Test the recipient’s own node alone first. On two independent devices record final authorization, signing, receipt, history lookup, verification and rendered frame. Bound clock error. Separate foreground, cold start, background push, offline, cross-region and hardware signer cohorts. Include timeouts and failures in the denominator.
2. On the same workloads compare the optional return path with no extra dependency on a relay. Measure missing routes, privacy costs, duplicate events and slow uplinks. Drop it if node delivery already meets the target or gains are small. No unsigned notice may credit funds.
3. Benchmark current formats on phones with native implementations, including multi-input spending and power limits. Evaluate the 99% under one second objective with sufficient independent samples and uncertainty bounds. If signing alone exceeds the budget, revisit wallet execution before considering a protocol change.
