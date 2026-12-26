# Waiting transactions and fees

- **Status:** Draft for Testnet v0 ([#86](https://github.com/post-quantum-reserve/core/issues/86) slice N4, item T3 of the [testnet work list](./roadmap.md#testnet-work-list), OPEN-7 of the [peer protocol](./p2p-wire.md)). Pre-launch: no coin exists yet.
- **Scope:** which transactions a node keeps while they wait for a block (its *mempool*), which it gives up, which it mines first, and how it passes them on. None of this is a consensus rule. Every node can choose differently, and a block may contain what its neighbours would not have kept.
- **Code:** [`crates/node/src/pool.rs`](../crates/node/src/pool.rs) implements sections 2 to 5 and [`crates/node/src/mempool.rs`](../crates/node/src/mempool.rs) section 6, with the file for a restart in [`crates/node/src/saved.rs`](../crates/node/src/saved.rs). The [node interface](./node-rpc.md#sendtransaction-transaction) uses both on the local test network. Section 9 lists what is left.

A payment here means one input and two outputs: 8,970 units of weight ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §4.3). A block holds 233 of them. A *rate* is a fee in atoms for 1,000 units of weight, as in the `feefilter` message.

## 1. What it has to achieve

1. **What pays most is mined first,** and is the last to be given up.
2. **Cheap spam cannot fill it up.** A full node still takes a better payment.
3. **Nobody can stop a sender from raising a fee,** at least not for free.
4. **Work and traffic are paid for.** A signature is about 7,900 bytes and the most expensive check, so everything cheaper comes first.
5. **Mining goes on** whatever is wrong with the waiting transactions.

## 2. What a node keeps

| Limit | Value | Reason |
| --- | --- | --- |
| Memory (G19) | 256 MiB, with the overhead of the node's own tables | About 28,000 payments, or 120 blocks: 4 hours `[computed]` |
| Lowest rate | 1,000, which is 1 atom for each unit | 8,970 atoms for a payment. See section 8 |
| Weight of a transaction | 265,000 | 33 inputs and two outputs, or one input and 502 outputs. The limit of 262,144 bytes for a `tx` message (OPEN-6) alone would allow 1,024 outputs, a quarter of a block by weight |
| Smallest spendable output | 7,930 atoms | Less than that costs more to spend, at the lowest rate, than it is worth. Every node would store it for ever |
| Connected transactions | 8 | Section 3 |
| Weight of a transaction that spends an output of a waiting one | 20,000 | Two inputs and two outputs weigh 16,900. Section 4 |
| Time | 14 days | Sweeps out what no miner wants. The transaction stays valid |

A waiting transaction can go into the next block, on top of the ones it depends on. One that is not valid yet is not kept here (section 7).

## 3. The order

A transaction can spend an output of another one that is still waiting. Transactions connected in this way, directly or through others, form a **cluster**. A miner must include a parent before its child, so neither can be judged alone: a child with a high fee can pay for a cheap parent.

Each cluster is cut into **chunks**, which are mined together. The first chunk is the set of transactions with the highest rate among all sets that contain the parents of their members. The second is the best of what remains, and so on. All chunks of all clusters, sorted by rate, are the order for everything:

- **a block** takes chunks from the top. One that does not fit is left out, with the rest of its cluster;
- **a full node** gives up chunks from the bottom;
- **a replacement** is judged by what it does to this order (section 4).

Bitcoin Core works in the same way [since version 31](https://github.com/bitcoin/bitcoin/blob/master/doc/release-notes/release-notes-31.0.md), with clusters of up to 64 transactions, whose best order is hard to find. **With 8, a node can try all 255 sets, so the order is always the best one** and the code stays small. The price is that a wallet can chain at most eight payments between two blocks. One payment can have 500 receivers, and blocks come every 2 minutes, so this should seldom hurt. The testnet will show it.

The heaviest cluster weighs 1,875,000 and fits into a block. Otherwise it could wait for ever.

## 4. Raising a fee

**Every waiting transaction can be replaced** by another one that spends one of the same coins. There is no signal to forbid it, because nodes could not enforce one. A payment in no block is therefore not final, and a shop must wait for blocks.

The new transaction takes the place of all those that spend its coins, and of everything that depends on them, if:

1. its fee is at least the sum of all their fees, plus 1 atom for each unit of its own weight. This pays for sending it through the network;
2. a miner earns at least as much as before in every amount of block space, and more in some. The comparison covers all clusters that change;
3. it does not spend an output of a transaction that it replaces;
4. it meets the limits of section 2.

Rule 1 alone would accept a very heavy transaction with a higher total fee, with which a full block earns less. Comparing only the rates of the old and the new one is not enough either: a new payment can take the place of a child and leave its parent behind without the fee that paid for it.

**Blocking a replacement.** The receiver of a payment can spend its output at once, and so attach transactions that rule 1 makes the sender pay for. This cannot be prevented completely without letting attackers send data for free, so the limits on children bound it. In the worst case seven children of 20,000 raise the price of a replacement from 17,940 to 157,940 atoms, at the lowest rate `[tested: crates/node/tests/pool.rs]`. Children that pay more also cost more to replace, but they pay for the parent too, so it is mined sooner.

The same receiver can use up the eight places, so that the sender cannot spend the change before the next block. Replacing the payment still works.

## 5. When it is full

The node gives up the worst chunks until the rest fits. If the new transaction would be among them, it is refused and nothing changes.

An eviction raises the lowest accepted rate to that of the best chunk given up, plus 1,000. Without this, an attacker could keep sending transactions that push each other out, and the network would carry them all for one fee. The raised rate halves every 4 hours, the time in which a full node's transactions are mined, until it is back at 1,000. A transaction must reach it together with the parents it pays for, and must pay 1,000 for itself.

A refusal for a low fee names the least fee that is high enough for these rates and for section 4 rule 1. It is exact for the moment. The payment can still lose under rule 2, or find the node full of better ones.

**Giving up a payment does not cancel it.** It stays valid, and somebody else may still have it. The [rule for wallets](./node-rpc.md#sendtransaction-transaction) does not change: only a payment that spends all coins of the old one makes it safe to pay anew.

## 6. Checks

A new transaction passes these steps in order, and the first failure ends it:

1. size and decoding;
2. already known, by `txid`. One with the same `txid` and another signature is dropped without blame;
3. the spending rules without the signatures: the coins exist and are mature, locks are met, amounts add up, each key matches its coin. This gives the fee;
4. sections 2 to 5, which took less than a millisecond in the worst case we built;
5. the signatures, within the budgets C16 and G16.

Steps 3 and 5 run the code that checks blocks (item T1), once with a signature check that always says yes and once with the real one.

**After a new block,** its transactions leave, and so does what spends the same coins. Nothing else can become invalid when a chain only grows, so nothing else is checked again.

**When blocks leave the active chain,** the node starts a new list. First come the transactions of these blocks, oldest first, and then the ones that were waiting. Each passes steps 3 and 4 again, but the rates and the smallest output do not apply, since a miner or this node has accepted it before. The raised rate and the time at which each waiting payment came carry over. A payment from a lost block counts as new. The list may go over its memory until all are back, because a cheap parent comes before the child that pays for it. Only then does the node give up the worst chunks, once. A signature that this node has checked stays valid, because it covers the coins with their amounts and owners, and not the block. For 27,000 waiting payments and one lost block this took 0.3 seconds on our cloud test machine, with the coins in memory `[measured]`. With the file for a restart (below), which is then written anew, it took 1.2 seconds. It goes back at most 30 blocks. Wallets have to send older payments again.

A payment can come back too heavy for a child, or as the ninth of its cluster, because a parent that was in a block waits again. Such a payment is still good, and is welcome as soon as the parent is mined again. Nodes that did not see the lost blocks refuse it too while the parent waits. So the node keeps it aside, with all that depends on it, and tries it again after each block. This list holds at most 16 MiB besides the 256, drops the oldest first, and ends after 14 days like any waiting payment. [`getpending`](./node-rpc.md#getpending-after) shows these payments too, so that a wallet does not take their coins for free. A new payment that spends one of the coins takes the old one off the list, with all that depends on it: the sender has chosen the new one since.

**A block for a miner** still passes the full check, signatures included, before the miner sees it. If that check refuses, one of the two checks has a fault. The miner gets a block without transactions at once. When a miner asks next, a few seconds later, the node looks for the shortest beginning of the chosen list that is refused, by halving: 8 checks for 233 payments, and at most 12 for any block. The miner gets the longest beginning that passed. Each beginning is a valid choice, because parents come first. The last transaction in it is the one to blame, and it leaves with all that depends on it. Dropping all waiting transactions instead would let one that finds such a fault empty every node.

**After a restart** the waiting payments are back, with the times at which they came. The node adds each payment that it accepts to a file at once, with a checksum, so a crash loses none that the operating system has got. After a power failure the last few seconds may be missing. When the chain changes, the node writes the file anew if more than 16 MiB and a quarter of what waits is of no use, or if payments from lost blocks are not in it. At a start it reads up to the first damaged record. The payments pass steps 3 and 4 again, but not the signatures: this node has checked them, and a block for a miner still passes the full check. Whoever can change the file can change the node's coins too, so it needs no more protection than those. The file still has payments that have left since. Each payment came after all that are before it, so **of two that spend the same coin only the later one comes back.** The rules for a replacement do not decide this again, because the older one may have left for its age before the newer one came. A payment that the node gave up for want of room can come back.

If the file cannot be written, for example because the disk is full, the node goes on without it, says so once, and writes it anew when the chain changes next. After a restart before that, payments that came while it could not write are missing, and one that was replaced since can wait again. For 27,000 waiting payments (206 MiB) a start took 1.7 seconds and 445 MiB of memory at most `[measured]`. Peers hear of these payments in the rounds of section 7.

## 7. Passing them on

The messages are in the [peer protocol](./p2p-wire.md) and do not change. This section says how a node uses them. It has to guarantee two things:

- **Delivery.** Every payment that other nodes can accept, and that keeps waiting, reaches every node that is connected to its maker through honest nodes with working connections. This normally takes seconds. Whatever goes wrong on the way, the next round (below) repairs it.
- **Origin.** What a peer sees of a payment depends on what waits in the mempool and on random times that are the same for all payments. It never depends on whether the payment was made at this node, was passed on, or came from a lost block. So a node has no list of its own payments, and treats them like any others after it has accepted them.

- **Announcing.** A new payment is announced to each peer that wants transactions, unless the peer has announced it itself (C17), after the random delay of OPEN-9. **A parent goes before its child,** in an earlier message or earlier in the same one. A peer may not know a waiting parent, because it came later, or because more than 2,048 others came since and pushed out the note (C17). Then the parent is announced again, just before the child, because a peer that lacks the parent cannot use the child. If a parent is below the peer's filter, its children are not announced either. Apart from that, the order in a message is one of chance, and another one for each peer. A child waits for its parents there. If it pulled them to the front, somebody who sends rows of payments that spend each other would get most of the first places. The order of arrival would undo the random delay: somebody who sends payments of their own could see between which two of them another one came. The order of the IDs would be the same for all peers. If they all have no budget left for the end of a message (C21), all of them would leave out the same payments, and somebody can sign again until their own ID is low.
- **Rounds: all that waits is announced again.** Every 10 minutes a peer hears of the next 1,000 waiting payments, from the newest to the oldest and then from the beginning. Parents always come along. A payment goes out in a round even if the peer has asked for it, or has announced it itself, since neither shows that it still has it. A peer that this node has chosen begins with its first round after 5 seconds, when its filter has come. Inbound peers have one common round, at the same moments, and a new one first gets what the others are about to hear. If inbound peers heard different things, somebody who opens a connection every second could see by those that hear of a payment when it came.

  Earlier drafts announced each payment once and had a special case for each way to lose it. Reviews kept finding more ways. The round makes no such difference, and it costs little: at most 32 KB for each peer every 10 minutes, which is 55 bytes a second, or 6.6 KB a second with 123 peers `[computed]`. A peer asks only for what it lacks.
- **`feefilter`.** A node tells its peers its lowest accepted rate, rounded up to the next of 1,000, 1,250, 1,563 and so on (steps of a quarter), so that the exact value does not identify it. It does so after the handshake, when the rate has risen by a third, and otherwise at most every 10 minutes. A full node names a rate above that of its worst chunk if that is higher, because it refuses everything below.

  So a node can accept a payment that its peers do not want to hear of, because it pays less than the next step. It then stays at this node until the filters of the peers fall below it, which takes 40 minutes in the median and up to 1.6 hours while the raised rate of section 5 falls `[computed]`. [`getfeerate`](./node-rpc.md#getfeerate-blocks) therefore never names a rate below that step.

  The sender compares it with the rate that the transaction reaches **without what depends on it**: that of its chunk in a cluster without its descendants. The peer judges it in the same way when it arrives, before any child. The rate of the whole chunk would be wrong: a parent that pays 1,000 with a child that pays 9,000 is in a chunk of 5,000, and a peer that asks for 3,000 would download the parent, refuse it and charge the sender. A transaction that the filter holds back goes out in a round after the filter has fallen far enough.
- **Asking.** At most 16 at a time from one peer (C14) and each transaction from one peer at a time. If only inbound peers have announced a transaction, the node waits 2 s for an outbound one. After 60 s without an answer it asks somebody else, chosen at random with outbound peers first. The first request stays charged to C21 until it is answered, also if the connection ends.

  **What a peer has announced in its newest message is requested first,** and each message from its beginning, where a parent comes before its child. A peer cannot know what this node refuses. Somebody can spend the same coins in a different way at each node, and then every node offers its peers payments that they must refuse. These use up C21, the budget for useless transactions, although the peers are honest. If the oldest went first, every good payment would wait until the budget had paid for all rivals, because C21 allows only one of 256 KB every 4 s. C21 therefore also refills at 64 KiB a second, about four times what blocks have room for. In a model with 20 nodes, 160 coins with a rival at each node and full blocks, 24 of 25 good payments had not reached half of the nodes after 10 minutes. With the two changes together all reached every node, in 9 s in the median. With 800 such coins and only four outbound peers, 69 of 70 did within 10 minutes `[measured]`. Each change alone was too slow.
- **Parent unknown.** The transaction waits in the orphan pool (G17). The node cannot ask for the parent, because `gettx` needs a `wtxid` that this peer has announced, and does not need to: an honest peer announces the parent first.
- **Dropped for want of room.** A transaction can leave the orphan pool or the queue for a check because these are full. The node then asks another peer that has announced it. Otherwise a peer could deliver a payment before its parent and follow it with 100 orphans, and the payment would be late.
- **Not valid yet.** Wallets write the height of the next block into a payment, so a node that has not seen the newest block cannot use it. A transaction that is valid only one or two blocks after the next one waits in the orphan pool too, and is checked again after each block. So does one whose cluster is full, or that is too heavy for a child, since the newest block may contain its parents.
- **While the node syncs** it asks for nothing. Once it has caught up, it asks each peer for the newest 1,000 that this one has announced meanwhile.
- **Refused ones** are remembered by `wtxid` for an hour (G18) and not requested again meanwhile, or until blocks leave the active chain. After that the node downloads one again if a peer still announces it, since the reason may be gone: the lowest rate has fallen, or a rival payment has left.
- **A payment from the node's own user** is announced like any other. If a wallet sends it again while it waits, nothing happens. Whoever watches would otherwise see the sender repeat it.

**Each path, checked against the two guarantees:**

| What happens | What repairs it |
| --- | --- |
| A payment is made while the node has no peer, or only peers that pass nothing on | The first round of the next peer that the node chooses, or the next common round for inbound peers |
| A peer asks for it and tells nobody, or the connection ends too early | The next round, and other peers |
| A message cannot be sent | An announcement returns to the queue. After a lost round, a peer that this node has chosen gets a new one from the newest at once, and an inbound one hears of these payments when the common round comes to them again |
| Rival payments use up the budget of honest peers (C21) | The newest message goes first, and each peer hears of the payments in it in another order. So a good payment does not wait for older rivals, and what one peer has no budget left for, another one brings. More than 64 KiB a second of new rivals can still delay some (below) |
| It is replaced | The new one is announced as a new payment. A peer that refuses it for an old rival tries again after an hour |
| It is given up for want of memory | The filter names a rate above it. When that falls, the peers that kept it announce it in a round |
| A block arrives and changes what is valid | Payments that came too early wait in the orphan pool |
| Blocks leave the active chain | Payments from them, and those kept aside, wait again and go out in the next round. What was refused before is forgotten |
| The peer was syncing, was a temporary one, or had forgotten the IDs (C15, C17) | The next round |
| A compact block needs payments that this node lacks | Its sender delivers them with the block. They are mined, so they need no relay |

**Limits that remain:**

- **A repair can be late.** With `n` waiting payments, all have gone out after `n / 1,000` rounds of 10 minutes, rounded up. That is 10 to 20 minutes for 2,000, and 4.5 hours for a full mempool of 27,000 payments that do not depend on each other `[computed]`. Parents go out again with each child, so rows of payments can take 4.5 times as long, 20 hours in the worst case that we built `[measured]`. Up to an hour comes on top if the peer has refused the payment before. A payment that comes while the rounds go through older ones waits until they begin anew, so that new payments cannot hold up old ones.
- **A node that only has inbound peers** and gets a new one, tells it of older payments up to 10 minutes later.
- **Two nodes that disagree about a payment** for good, for example because each keeps the other's rival, send it once an hour for nothing. What depends on such a payment waits as an orphan and is not remembered as refused, so it comes with every round. With 500 families of this kind, each node downloaded 150 KB a second for nothing `[measured]`.
- **An attacker with rivals still costs traffic:** a node downloads up to 64 KiB a second for nothing from each peer (C21), and 256 KiB a second from all inbound ones together (G23), so 768 KiB a second with eight outbound peers `[computed]`. A node also sends its own versions to all inbound peers that have others, and G25 does not count that: up to 7 MiB a second with 112 of them `[computed]`.
- **An attacker who sends each node more than 64 KiB of new rivals a second** can still delay some payments, because each peer then has budget for a part of its new payments only. A payment is late when it falls into the other part at every peer. With 126 KB a second to each of 20 nodes with eight outbound peers, 1 of 82 good payments had not reached half of the nodes after 5 minutes. With 253 KB a second it was 2 of 21 `[measured]`. Rivals in rows of eight do no more harm than single ones. A payment made together with its parent waits for two places, and is late more often: 6 of 42 with 126 KB a second `[measured]`. The lowest rate rises only when the mempools are full.
- **A node that only has inbound peers** can lose the good payments too in such an attack, mostly for up to an hour `[computed]`. While the attack goes on it can take longer: in a model, single ones were missing for more than 100 minutes `[measured]`. Once G23 is used up, it asks an inbound address group for no more than 1 MiB an hour. A node with outbound peers does not depend on them.
- **The times still say something about the origin.** Whoever has one connection to every node can name the first node that announces a payment. In a model with 60 nodes this was the maker in 57% to 67% of 300 payments. New connections add nothing: with one a second to each node, the result was the same `[measured]`. Tor, or a node that is not the user's own, hides more (OPEN-9).
- **Only waiting payments come again.** After 14 days, or when a node has given up a payment and no other keeps it, the wallet has to send it again.

**No packages.** A parent below the lowest rate is refused even if a child would pay for it, because the parent comes alone. Its sender has to replace it. Bitcoin Core also accepts [one parent with one child](https://en.bitcoin.it/wiki/Cluster_mempool) as a pair. We can add that later without a new message, since the child waits in the orphan pool anyway. It matters most for payments that are signed long before they are sent, and Testnet v0 has no contracts that need it.

## 8. Open choices

These are working defaults that Claude chose. Each can change in a release, before or after Mainnet, and the operator of a node can set all but the cluster size. Nodes that differ much pass on less to each other, so the defaults matter.

| Choice | Default | What the testnet should show |
| --- | --- | --- |
| Lowest rate | 1,000 | Nothing about the price, because test coins have none. At this rate a full block pays 0.021 CTN, against a subsidy of almost 8 CTN at the start, so **the lowest rate does not deter spam while the coin is cheap.** The weight limit of blocks still bounds the damage. The default needs a second look before Mainnet and again when the price is known |
| Heaviest relayed transaction (OPEN-6) | 265,000 of weight and 262,144 bytes | How often exchanges and pools reach it, and how long such transactions take to spread |
| Smallest output | 7,930 atoms | Whether wallets produce smaller change. It follows the lowest rate |
| Cluster size | 8 | How many payments are refused for it. 16 would still be exact, at 256 times the work or more for the largest clusters |
| Pairs of parent and child | Not accepted | How often a parent is stuck below the raised rate |
| Memory | 256 MiB | Whether blocks are missing transactions that nodes had given up |

## 9. What is left

Nothing in this draft. [`pqr-node`](./running-a-node.md) uses one list for its peers and for the programs on the same computer.

## 10. Tests

[`crates/node/tests/p2p_relay.rs`](../crates/node/tests/p2p_relay.rs) covers section 7 without sockets: whom a node asks and when, each limit, and what it announces. In one test, 12 connected nodes pass on 100 payments, some of which spend others. Every node gets every payment and asks for it once. In another, 40 random networks lose messages and payments, sync, move their filters, and have a peer that asks for everything and tells nobody, and still every payment arrives everywhere. A third compares two nodes that get the same two payments at the same time, with the maker of each exchanged. Early and late peers, inbound and outbound, must see exactly the same. [`crates/devnet/tests/payments.rs`](../crates/devnet/tests/payments.rs) does the same with whole nodes over real connections, and with a peer that sends what it should not.

[`crates/node/tests/pool.rs`](../crates/node/tests/pool.rs) covers the two conditions of item T3: a full pool of cheap spam admits a better payment, and the heaviest and cheapest children cannot block a replacement. It also runs random additions, replacements and blocks against a slow model that tries every order of every cluster, and random additions to full pools against another that says what is given up, what the lowest rate becomes and which fee is the least. And it compares the memory that is counted with the memory that is used.

[`crates/devnet/tests/mempool.rs`](../crates/devnet/tests/mempool.rs) runs section 6 on a whole node with real signatures: reorganizations, payments that wait aside, and a failure of the storage at each step. [`crates/devnet/tests/templates.rs`](../crates/devnet/tests/templates.rs) plants a transaction that only the full check refuses.
