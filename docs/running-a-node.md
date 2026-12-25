# Running a node

- **Status:** Draft for Testnet v0 ([#86](https://github.com/post-quantum-reserve/core/issues/86)). Pre-launch: no coin exists yet.
- **Scope:** the program `pqr-node`, which joins the parts of a node: block storage, the block and spending rules, the [peer protocol](./p2p-wire.md), the [waiting transactions](./mempool.md) and the [interface for local programs](./node-rpc.md).
- **For tests only.** The rules are not admitted yet ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §8). So the program runs only the local test network and rehearsals of a launch, and coins there have no value.
- **Code:** [`crates/node-cli`](../crates/node-cli).

## 1. Two computers

```sh
cargo build --release -p node-cli -p devnet -p wallet

# On the first computer, here 10.0.0.1:
target/release/pqr-node run ./node-data --listen 0.0.0.0:19333

# On the second one:
target/release/pqr-node run ./node-data --listen 0.0.0.0:19333 --seed 10.0.0.1:19333

# On either, in another terminal:
target/release/pqr-node status
target/release/pqr-devnet mine rpqr1... 10      # an address from pqr-wallet
```

The blocks appear on both. The wallet and `pqr-devnet mine` work with this node as they do with [`pqr-devnet run`](./node-rpc.md#5-a-local-test-network). Do not run both programs at once on one computer with the same port. [`AGENTS.md`](../AGENTS.md) §3 item 5 bans long mining on hosted computers.

| Option of `run` | Meaning |
| --- | --- |
| `--listen <address:port>` | Accept connections from other nodes. Without it the node only connects to others |
| `--announce <address:port>` | The address at which others reach this node. It is passed on to them. Needs `--listen` |
| `--seed <address:port[=operator]>` | A node to connect to first. Can be repeated. Seeds with the same operator name count as one source |
| `--rpc-port <port>` | The port for programs on this computer, 19332 if it is left out |
| `--launch <file>` | Run a rehearsed launch instead of the local test network. The file is the answer of the [launch tool](../tools/genesis-beacon/LAUNCH.md#from-the-answer-to-a-node). The node derives the genesis block itself and stops if it does not have the ID in the answer |
| `--private` | With `--launch`: the nodes have private addresses, such as 10.0.0.1 |

A node without seeds and without known nodes takes itself for the first one of its network and starts with the chain it has. A node that names a seed looks for the best chain first. If two nodes name each other, the one that starts first tries again about once a minute, so the first contact can take that long.

If a node loses the only other node it knows, for example because that one restarts, it tries again after about a minute on the local test network and with `--private`. On a public network this takes 16 to 32 minutes. Restart the node to connect at once.

## 2. Stopping and restarting

Ctrl-C or SIGTERM stops the node after the block that it is checking. A second signal ends it at once. That is safe too, as is a crash or a power cut: at the next start the node goes back to the last block that is whole on disk and downloads the rest again.

The node ends by itself, with an error and exit code 1, when it cannot go on, for example when a write to its database fails in a way that needs a new start. A service manager should then start it again.

While the disk is full, the node keeps its last good state and refuses new blocks. If a block from another node cannot be put aside in `bodies/`, the node reports the failure and tries again. If a write to `blk*.dat`, `index.redb` or `headers.redb` fails, it ends as above. New headers are written once a minute, so a node whose disk stays full usually ends within a minute.

| In the directory | Content | If it is lost |
| --- | --- | --- |
| `blk*.dat` | Every block | The node refuses to start ("the archive is missing"). Delete `index.redb` too, and it downloads all blocks again |
| `index.redb` | The unspent coins | Made again from the blocks |
| `headers.redb` | The headers of all known chains | Made again from the blocks and from other nodes |
| `bodies/` | Blocks that wait for the one before them | Emptied at every start anyway |
| `waiting` | Transactions that wait for a block | They are gone, unless another node or the wallet sends them again |
| `peers.dat` | Addresses of other nodes, saved every 10 minutes and at the end | The seeds name others |
| `synced` | Nothing. It is there once the node has caught up with all its seeds | The next start waits for the seeds again |

Only one program can use the directory at a time.

## 3. What the node says

`pqr-node status` shows the answers of [`getchaininfo`](./node-rpc.md#getchaininfo) and [`getnetworkinfo`](./node-rpc.md#getnetworkinfo). The program also prints a line when its height or its state changes, at most every five seconds.

## 4. Limits of this draft

- The interface for programs answers only on 127.0.0.1 and has no password. Any program on the computer can use it.
- Without `--launch` the network counts as private, so the node accepts private addresses and tries a lost node again sooner. A rehearsed launch counts as public unless `--private` is there. Before a public testnet, no start may take a network for private without being told.
- Seeds are IP addresses, not names. There is no list of public seeds, because there is no public network.
- A serving node reads at most 50 requests a second from one peer after the first 1,000 ([C7](./p2p-wire.md)). While syncing, a node mostly asks for one block at a time, so a chain of very small blocks arrives at about 50 blocks a second from each peer `[measured]`. Large blocks are limited by the line first.
