# Node interface and local test network

- **Status:** Draft for Testnet v0 ([#86](https://github.com/post-quantum-reserve/core/issues/86) slice N3, [#96](https://github.com/post-quantum-reserve/core/issues/96), items T1 and T9 to T11 of the [testnet work list](./roadmap.md#testnet-work-list)). Pre-launch: no coin exists yet.
- **Scope:** how a miner, a wallet or a shop on the same computer talks to a node. None of this is a consensus rule. Nodes talk to each other in another way, the [peer protocol](./p2p-wire.md).
- **Code:** [`crates/node-rpc`](../crates/node-rpc) is the interface. [`crates/devnet`](../crates/devnet) is a node of the local test network without connections (program `pqr-devnet`), and [`crates/node-cli`](../crates/node-cli) is one that [talks to others](./running-a-node.md) (program `pqr-node`). They check blocks with the node's own rules, which are not admitted yet ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §8), so it is for tests only.

## 1. Requests

The interface is [JSON-RPC 2.0](https://www.jsonrpc.org/specification) over HTTP/1.1, one `POST /` per connection:

```sh
curl http://127.0.0.1:19332/ -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getchaininfo","params":{}}'
```

It is stricter than the standard, so that a mistake shows up at once. Every call needs an `id`, parameters have names, and an unknown or repeated field is an error.

- Hashes, blocks and transactions are hexadecimal text of their bytes on the chain, in that order. Nothing is reversed, unlike in Bitcoin.
- Targets and work are the exception: they are numbers, written as 64 (`chain_work`: 96) hexadecimal digits with the highest first.
- Amounts are whole atoms. All amounts are below 2^53, so programs that keep JSON numbers as floating point lose nothing.

| Code | Meaning |
| --- | --- |
| `-32700` | The request is not JSON |
| `-32600` | It is not a call, or a batch is empty or has too many calls |
| `-32601` | There is no such method |
| `-32602` | The parameters are wrong. The message says where |
| `-32603` | A fault of the node, such as a full disk. It never says anything about what the caller sent |
| `-32001` | The result does not fit into the response any more |
| `-32002` | The transaction is refused. The message says why |

**Who can call.** The server listens only on this computer's own addresses (`127.0.0.1` or `::1`), and the code refuses any other. There is no password, so every program and every user of this computer can call it. That is enough for a test network: no method reveals or spends anything, because keys stay in the [wallet](./wallet-format.md). A web page open on the same computer cannot call it: requests need `Content-Type: application/json` and a `Host` that names this computer, and those with an `Origin` are refused.

## 2. Limits

Each limit on size or number is tested at its value and one past it (item T9). The time limit is tested with a shorter time.

| Limit | Value | Past it |
| --- | --- | --- |
| Request body | 4,198,400 bytes: a full block as hexadecimal text and 4,096 bytes around it | HTTP 413 |
| First line and headers | 8,192 bytes | HTTP 431 |
| Calls in a batch | 16 | One error `-32600`, and none of them runs |
| Response body | 8,396,800 bytes: two full blocks | Error `-32001` in place of each result that does not fit |
| Requests at the same time | 8 | HTTP 503 |
| Characters in an `id` | 64 | Error `-32600` |
| Time to receive a request, and again to send the response | 30 seconds each | HTTP 408, or the connection is closed |

## 3. Methods

### `getchainspec`

Gives the network, the genesis ID, and the constants that this node's rules really use: sizes, limits, block time, supply and signature schemes. The values come from the code that applies them. A test compares them with a list written by hand from the [specification](../rfcs/specs/wave2-tier1-consensus.md), so a changed constant fails CI (item T10). The limits of the spending rules, such as the 720 blocks before a coinbase can be spent, join when those rules are admitted.

### `getchaininfo`

Gives `genesis_id`, `height`, `tip` (a block ID), the tip's `timestamp` and `n_bits`, `chain_work`, and `pending_transactions`, the number of transactions that wait for a block.

### `getblocktemplate {locking_digest, coinbase_weight}`

Gives the next block, ready except for its proof of work, with one coinbase output to `locking_digest`:

| Field | Meaning |
| --- | --- |
| `block` | The whole block. Its first 32 bytes are the nonce, which is zero |
| `target` | The proof of work must not be above it |
| `height`, `parent` | Where the block belongs |
| `reward_atoms` | What the coinbase pays: the subsidy and the fees |
| `fee_atoms` | The fees in it |

A miner tries nonces until the header's `pow_hash` ([Wave 2 §2.2](../rfcs/specs/wave2-tier1-consensus.md#22-identity-and-pow)), read with the highest byte first, is not above `target`. The header is the first 144 bytes of the block. Then it sends the block to `submitblock`. It should ask for a new template every few seconds, because the time, the transactions or the parent may have changed.

**Every template has passed the full check of a block, except proof of work, before a miner sees it** (item T1). The node takes the waiting transactions that [pay most](./mempool.md#3-the-order). Each was checked with the same rules when it came. If the check of the whole block still refuses, one of the two is wrong. The node then gives out a block without transactions at once, because mining must go on. At the next call it [finds the transaction to blame](./mempool.md#6-checks), drops it and gives out a block with those before it.

A program that pays several miners at once, such as [`pqr-pool`](./mining-pool.md), puts its own coinbase into the template. It passes the weight of that coinbase as `coinbase_weight`, so that the node leaves room for it: 512 for each output, and the bytes around them. The value is optional and at most 524,488, which is enough for 1,024 outputs. Afterwards both roots in the header must be computed again, and the result passes `checktemplate` before anybody mines on it.

### `checktemplate {block}`

Gives `valid`: whether the block could follow the tip, by every rule except proof of work. It does not look at the clock, so `submitblock` can still answer `too_early`. It stores nothing. `false` does not say why. A block whose parent is not the tip any more is `false` too.

### `submitblock {block, prefer}`

With `prefer` set to `true`, the block wins a tie: if its chain has exactly as much work as the active one, the node changes to it. It never wins against more work, and it is checked like any other. The value is optional. Without it, the block that came first stays. The node forgets the choice when it restarts. A mining pool and its miners need this to [work on the same block](./mining-pool.md#how-they-work).

| `status` | Meaning |
| --- | --- |
| `active` | The block is the new tip, or an earlier block of the active chain |
| `side_branch` | It is kept, but its chain does not have more work than the active one. If it was preferred, it has less |
| `invalid` | It breaks a rule |
| `unknown_parent` | The node does not have the block before it |
| `too_early` | Its time is more than 900 seconds ahead of this computer's clock. It is not judged, because it can be valid later. If this happens with your own blocks, check the clock |

### `sendtransaction {transaction}`

Adds a signed transaction to the ones that wait for a block and gives its `txid` and `fee_atoms`. It must be valid in the next block, on top of the ones already waiting. Sending the same payment again while it waits is harmless. A payment costs the node the check of its own signatures, however many others wait.

The node keeps 256 MiB of transactions, mines those first that pay most, and refuses with code `-32002` what its [policy](./mempool.md) does not keep. If the fee is too low, the message names the least one that is enough. A payment that spends a coin of a waiting one replaces it if it [pays enough more](./mempool.md#4-raising-a-fee). Two things follow for wallets:

- A waiting payment is lost when better ones push it out, or after 14 days. One in a block that another chain replaces waits again, unless more than 30 blocks are replaced. A wallet should keep its payments and send them again until they are deep enough.
- A payment that is already in a block of the active chain is refused like one whose coins are gone (`-32002`, "it is not valid in the next block"). Look for its `txid` in the blocks. If it is in none, it can still go through later, because a signed payment never expires. A new payment must then spend all of its coins, or both can go through. The test wallet does this with [`send --instead-of`](./wallet-format.md).

### `getpending {after}`

Gives `transactions`, the ones that wait for a block, parents before children. A wallet can see there which of its coins are already spent. This includes payments that wait until [the one before them](./mempool.md#6-checks) is in a block again.

One answer holds about 2 MB. If there are more, `next` is a number, and passing it as `after` gives the rest. Otherwise it is `null`. Without `after` the answer starts at the beginning. Each answer also names the `tip`, a block ID. If it changes from one answer to the next, start again.

### `getfeerate {blocks}`

Gives `rate`, the least that a payment with one input and two outputs has to pay to be mined within this many blocks, in atoms for 1,000 units of weight. It assumes that nothing better comes and that all miners have the same transactions, so it is no promise. A heavier payment can come later. If the waiting transactions leave room, it is the lowest rate that the node accepts, rounded up to the next step of [`feefilter`](./mempool.md#7-passing-them-on). Other nodes do not hear of a payment below that step.

### `getblock {height}`

Gives the `id` and the `block` at this height of the active chain, or `null` above the tip.

### `getworkabove {block_id}`

Says how much work protects a payment in this block (item T11):

| Field | Meaning |
| --- | --- |
| `blocks` | This block and the ones after it |
| `work` | The expected number of hashes in them |
| `blocks_at_tip_difficulty` | `work` divided by the work of one block at the tip's difficulty, rounded down |

The answer is `null` if the block is not in the active chain. The two counts differ when the difficulty has changed: a hundred easy blocks can cost an attacker as much as three of today's. The node gives **no advice** on how much is enough. That depends on the amount, on who the payer is and on what hashing power costs to rent, and the node knows none of these.

Example: at the easiest target, 2^252, a block needs 15 hashes (`floor(2^256 / (2^252 + 1))`). If three blocks of 16 follow, `blocks` is 4 and `work` is 63. `blocks_at_tip_difficulty` is 3, because 63 / 16 is 3.9.

### `getnetworkinfo`

Only `pqr-node` has this method. It says how the node stands with [other nodes](./running-a-node.md):

| Field | Meaning |
| --- | --- |
| `listening` | The address that accepts connections, or `null` |
| `connections` | How many connections there are |
| `first_sync_done` | Whether the node has looked for the best chain and caught up with it |
| `synced` | Whether it has caught up with the chains that others have shown it. It stays `true` until more than 16 blocks are missing |
| `best_header_height` | The height of the best chain by its headers. Its blocks may still be missing |
| `last_failure` | The last failure of this computer, such as a full disk, or `null` |

## 4. What a miner should know

- The node never tells a miner to stop. Its warnings about the chain are for people who receive payments (item T12).
- A template says nothing about how much of the network sees the same tip.
- Pools and miners for other computers need their own program between them and the node. The interface itself never leaves the computer.

## 5. A local test network

The local network (regtest) has its own genesis block, prefix (`rpqr`) and addresses. Its target is so easy that a computer finds a block in a few milliseconds. The difficulty rule is the real one, but the genesis block has the time 0 (the year 1970), so the chain always looks late and stays at the easiest target.

```sh
cargo build --release -p devnet -p wallet -p wallet-online
target/release/pqr-devnet run ./devnet-data            # keeps running; port 19332

# In a second terminal:
genesis=1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3
target/release/pqr-wallet new ./wallet.txt --network regtest --genesis $genesis
target/release/pqr-wallet address ./wallet.txt         # prints rpqr1...
target/release/pqr-devnet mine rpqr1... 720            # now the first coin can be spent
target/release/pqr-wallet-online balance ./wallet.txt
target/release/pqr-wallet-online send ./wallet.txt rpqr1... 2.5 --out ./payment.txt
target/release/pqr-devnet mine rpqr1... 1              # puts the payment into a block
target/release/pqr-devnet call getchaininfo
```

The [wallet formats](./wallet-format.md#7-a-wallet-with-a-node) describe the wallet's commands.

`pqr-devnet rehearse <answer> <directory>` runs the same node on the genesis block of a rehearsed launch. The answer is what the [launch tool](../tools/genesis-beacon/LAUNCH.md#from-the-answer-to-a-node) prints when a launch is ready. The node derives the block itself and stops if it does not have the ID in the answer. Give the wallet that ID.

`pqr-devnet` is one node without connections. For several nodes use [`pqr-node`](./running-a-node.md), which has the same interface. Deleting the directory starts a new chain. `mine` stops after 10,000 blocks and gives up on a block after 100,000 tries, so it is of no use as a real miner. [`AGENTS.md`](../AGENTS.md) §3 item 5 bans longer proof-of-work runs on hosted computers.
