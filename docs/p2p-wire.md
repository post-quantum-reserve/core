# Peer-to-peer protocol, version 1 (draft)

- **Status:** Draft for Testnet v0 ([#86](https://github.com/post-quantum-reserve/core/issues/86), slice N4). [`crates/node/src/p2p`](../crates/node/src/p2p/mod.rs) implements the messages, the handshake, the rule that data must have been asked for, the connections with their limits (section 11 lists them), the address table with the choice of peers (sections 10 and 10.1), header sync (section 7), and the download and relay of blocks, also in compact form (section 8). These parts are joined, so a node finds and keeps peers, fetches their headers and blocks, and gives the blocks to its store. The consensus rules sit behind interfaces that only tests implement here, until those rules are admitted. Transaction relay is not implemented. Pre-launch: no coin exists yet.
- **Not consensus.** This document is not part of the consensus definition and is never listed in `SPEC-MANIFEST.sha256`. It may change after launch without changing the coin: a node that speaks another peer protocol, or none, is on the same chain if it applies the same consensus rules. No message, limit or time in this file can make a block valid or invalid.
- **Precedence:** [`CONSTITUTION.md`](../CONSTITUTION.md) and the frozen specification win over this file. Today that specification is the [wave 2 specification](../rfcs/specs/wave2-tier1-consensus.md) ("wave 2" below) and the locked Lean statements.
- **Goal:** a team that has only this file and the frozen specification can write a node that talks to ours.
- **Open choices:** items marked **OPEN-n** are undecided and listed in [section 13](#13-open-choices). Where a node needs some answer to work at all, the text gives a *working default*. A default is a placeholder, not a decision. Two items, OPEN-1 and OPEN-11, are [decided for the first testnet](https://github.com/post-quantum-reserve/core/issues/86) and open only for Mainnet.

"MUST", "SHOULD" and "MAY" describe what a version 1 node does. Numbers tagged `[computed]` were recomputed by script, and `[estimate]` marks analysis with no measurement behind it. The limits in section 11 are starting values that no test or benchmark has checked yet.

## 1. What the frozen specification supplies

These are used here and not repeated:

| Item | Where it is defined |
| --- | --- |
| Bytes of a header, transaction and block, and canonical decoding | Wave 2 §§2.1, 4.1, 4.2; `CodecSpec.lean` ([#87](https://github.com/post-quantum-reserve/core/issues/87)) |
| `block_id`, `pow_hash`, `txid`, `wtxid` | Wave 2 §§2.2, 2.3 |
| Genesis ID of each network | Wave 2 §3.1 |
| Header rules: timestamps, `n_bits`, proof of work, cumulative work | Wave 2 §§1, 2.2, 3.2, 3.3 |
| When a block is rejected, deferred or cached as invalid | Wave 2 §3.4 |
| Block weight and `B_MAX = 2,097,152` bytes | Wave 2 §4.5 |

Below, `Header`, `Transaction` and `Block` mean exactly those encodings. A header is 144 bytes. If [#72](https://github.com/post-quantum-reserve/core/issues/72) changes that before the freeze, the sizes derived from it here change too.

## 2. Conventions

- Integers are unsigned and little-endian: `u8`, `u16`, `u32`, `u64`. Times are `u64` Unix seconds.
- IDs are 32 bytes in hash output order, the order in which the frozen specification embeds them. Nothing is byte-reversed.
- `a ‖ b` is concatenation. `T × n` is `n` values of type `T` back to back, with no separator.
- Counts have a fixed width, so each message has one encoding. Unless the message says otherwise, leftover bytes after the last field make it malformed.
- Lists of IDs contain no duplicates. A duplicate makes the message malformed.
- SHA3-256 calls made only for this protocol start with the ASCII text `PQR-P2P-`. Its first byte, `0x50`, is not in the wave 2 §2.3 tag registry, so these inputs can never equal a consensus input.

## 3. Transport

**OPEN-1: encryption.** Decided for the first testnet: none, so nodes use plain TCP. Mainnet is open. Everyone on the network path can then read, block, delay or change the traffic, and can recognize it as ours. Block validity does not depend on the transport, because every header, block and transaction is checked on arrival. Privacy and resistance to filtering do depend on it.

[#86](https://github.com/post-quantum-reserve/core/issues/86) rules out elliptic curves and lattices in the node, which excludes the usual key exchanges (X25519, secp256k1, ML-KEM). The candidates that remain:

| Candidate | For | Against |
| --- | --- | --- |
| Plain TCP | Nothing to break or maintain | No privacy, easy to filter |
| HQC, a code-based key exchange, plus a symmetric cipher | HQC-1 costs 2,241 + 4,433 bytes per handshake ([October 2026 specification](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf)) | NIST selected it in 2025 but has published no draft standard as of December 2026. Young code |
| Classic McEliece plus a symmetric cipher | Oldest and most studied code-based scheme, [ISO standard since June 2026](https://classic.mceliece.org/iso.html) | Public keys of roughly 0.5 MB and up, a cost and a denial-of-service risk per handshake. After new attacks were published in 2026, the German BSI [advises against it for new developments](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf?__blob=publicationFile&v=2) (29 September 2026), although none is practical at the sizes it had recommended |
| Symmetric key shared in advance | Hash and cipher assumptions only | Works only between operators who already know each other |

An encryption layer without authentication hides traffic from a passive listener only. How a node would authenticate a peer is part of the same open choice.

An encrypted transport can be added later without breaking version 1: a node that accepts both reads the first four bytes of a connection, and anything other than the plain magic of section 4 selects the other transport. Someone in the middle could still force both sides back to plain TCP. So a release that adds encryption must mark, for each first peer, whether the node may only reach it encrypted.

**Ports.** No default port is assigned. Every address carries its port.

## 4. Frames

Everything on a connection is a sequence of frames:

| Offset | Field | Type | Meaning |
| --- | --- | --- | --- |
| 0 | `magic` | 4 bytes | First four bytes of the network's genesis ID |
| 4 | `type` | `u16` | Message type (section 5) |
| 6 | `length` | `u32` | Payload bytes that follow the checksum |
| 10 | `checksum` | `u32` | CRC-32C of `type ‖ length ‖ payload` as sent |
| 14 | `payload` | `length` bytes | |

CRC-32C is the Castagnoli variant (reflected polynomial `0x82f63b78`, initial value and final XOR `0xffffffff`), which gives `0xe3069283` for the ASCII text `123456789`. It catches accidental damage. It is no protection against an attacker.

A receiver handles a frame in this order, and stops at the first failure:

1. Read the 14 header bytes. A wrong `magic` disconnects.
2. Compare `length` with the maximum for that `type` in the current state (sections 5 and 11), **before** reserving memory or reading the payload. Too long disconnects.
3. Reserve `length` bytes from the memory budgets. If a budget is full, wait before reading on. TCP then slows the sender.
4. Read the payload before the frame deadline. Missing it disconnects.
5. Check the checksum. A mismatch disconnects, because the stream can no longer be trusted. It says nothing about the peer's honesty.
6. Decode. A malformed payload disconnects.

**Deadline.** `deadline(n) = 30 s + n / 32,768 s` for `n` bytes, measured from the first byte to the last and not restarted by partial progress. A full block gets 94 s `[computed]`. Time spent waiting on the receiver's own budget does not count. The same deadline applies to a frame being sent: a peer that does not drain it in time is disconnected.

**Unknown types.** After the handshake, a node ignores a frame of unknown type if its length is at most 65,536 bytes, and charges it to the peer's budget. Types `0x8000` to `0xffff` are for experiments and will not be assigned.

## 5. Messages

"Asked" means that a frame is accepted only as the answer to an outstanding request, or, for `cmpctblock`, from a peer selected with `setrelay`.

| Type | Name | Payload | Max payload (bytes) | Asked |
| --- | --- | --- | --- | --- |
| `0x0001` | `hello` | Section 6 | 1,024 | no |
| `0x0002` | `feature` | `id: u16 ‖ data: 0..=64 bytes` | 66 | no |
| `0x0003` | `ready` | empty | 0 | no |
| `0x0004` | `ping` | `nonce: u64` | 8 | no |
| `0x0005` | `pong` | `nonce: u64` | 8 | yes |
| `0x0010` | `getaddr` | empty | 0 | no |
| `0x0011` | `addr` | Section 10 | 52,002 | no |
| `0x0020` | `getheaders` | Section 7 | 2,085 | no |
| `0x0021` | `headers` | Section 7 | 288,006 as an answer, 1,158 as an announcement | see section 7 |
| `0x0022` | `getblock` | Section 8 | 514 | no |
| `0x0023` | `block` | `Block` | 2,097,152 | yes |
| `0x0024` | `cmpctblock` | Section 8 | 262,144 | yes |
| `0x0025` | `getblocktxn` | Section 8 | 8,224 | no |
| `0x0026` | `blocktxn` | Section 8 | 2,097,152 | yes |
| `0x0027` | `setrelay` | `mode: u8` (`0` or `1`) | 1 | no |
| `0x0030` | `txinv` | `count: u16 (1..=1,000) ‖ wtxid × count` | 32,002 | no |
| `0x0031` | `gettx` | `count: u8 (1..=100) ‖ wtxid × count` | 3,201 | no |
| `0x0032` | `tx` | `Transaction` | 262,144 | yes |
| `0x0033` | `feefilter` | `min_fee_rate: u64`, atoms per 1,000 weight units | 8 | no |
| `0x003f` | `notfound` | `kind: u8 ‖ count: u8 (1..=100) ‖ id × count` | 3,202 | yes |

`notfound` kinds are `0` for a block (IDs are `block_id`), `1` for a transaction (`wtxid`) and `2` for `getblocktxn` (one `block_id`).

A node answers requests on one connection in the order they arrived. No message reports an error: a node that rejects something drops it or disconnects.

A request stays outstanding until it is answered or its deadline (C13) disconnects the peer, even if the node has meanwhile got the same data elsewhere. So an honest answer is never unasked, and a `block`, `cmpctblock`, `blocktxn` or `tx` that nobody asked for disconnects. A `pong` or `notfound` that answers nothing is dropped and charged to the peer's budget. An answer to an outstanding request that is not the next one in order disconnects. One `notfound` may cover several requested IDs that follow each other, but no ID beyond them.

The time for an answer starts when the request leaves, not while it waits behind a large frame. Each request then gets `deadline` of the largest answers to all requests that are outstanding at that moment, itself included, and later answers or requests do not change it. The time that the node spends on its own work after a frame, or waits for its own memory, is added.

`ping` SHOULD be sent after 120 s without receiving a frame. A missing `pong` after 60 s disconnects, unless the peer still owes an earlier answer, which C13 covers.

## 6. Handshake and versions

1. The side that opened the connection sends `hello`.
2. The other side checks it and answers with its own `hello`.
3. Each side then sends any number of `feature` frames up to the limit, followed by `ready`.
4. After both `ready` frames, all other messages are allowed. Before that, any other message disconnects, also one of unknown type. A `hello`, `feature` or `ready` after that disconnects too.

The whole handshake has one 30 s deadline, which includes opening the connection. `hello`:

| Field | Type | Meaning |
| --- | --- | --- |
| `max_version` | `u16` | Highest version the node speaks |
| `min_version` | `u16` | Lowest version it accepts. `1 ≤ min_version ≤ max_version`, else malformed |
| `genesis_id` | 32 bytes | `expected_genesis_id` of the network. A different value disconnects |
| `services` | `u64` | Bit field below. Unknown bits are ignored |
| `nonce` | `u64` | Random per connection. A node that receives a nonce it sent itself has connected to itself and disconnects. The side that accepted the connection sees it first, so a node that wants to forget the address has to look up which of its own unfinished handshakes sent the nonce |
| `height` | `u64` | Height of the sender's best chain. A hint, never a reason to trust or prefer a chain |
| `flags` | `u8` | Bit 0: send me transactions. Other bits are sent as 0 and ignored |
| `agent_len` | `u8` | `0..=64` |
| `agent` | bytes | Software name in printable ASCII (`0x20..=0x7e`). MAY be empty, and an exact name helps anyone who wants to attack that software |
| *later fields* | bytes | A later version may append fields. Version 1 ignores them up to the 1,024-byte limit |

Services: bit 0, `FULL_HISTORY`, serves every block since genesis. Bit 1, `RECENT_BLOCKS`, serves at least the last 10,080 blocks (about 14 days). A node that sets neither may answer any `getblock` with `notfound`.

**Version.** The connection uses `v = min(max_version_a, max_version_b)`. If `v` is below either side's `min_version`, both disconnect. This file is version 1. A change that an existing node would misread needs a new version number.

**Features.** Additions that both sides can ignore use `feature`. A feature is active on a connection only when both sides sent its `id`. Version 1 defines none, and a node ignores an unknown `id`. A repeated `id` disconnects. This lets nodes add a relay scheme without a version change.

**OPEN-2: support for old versions.** The consensus rules never change after launch, so a node written then should still find peers decades later. Working default: every later node keeps accepting version 1.

## 7. Headers

`getheaders`: `request_id: u32 (not 0) ‖ count: u8 (1..=64) ‖ block_id × count ‖ stop_id: 32 bytes`

The IDs are the locator. They run from the newest block on the sender's chain back to genesis: the last ten, then in steps that double, and always the genesis ID last. The receiver finds the first ID that is on its own best chain and answers with the headers that follow it, oldest first, up to `stop_id` (included) or 2,000 headers. A `stop_id` of 32 zero bytes means no stop. If its chain has nothing after that ID, or the node is still in its first sync, it answers with zero headers. The first sync ends when, for the first time since it started, the node has connected every block of the chain it chose in section 8, or when 10 minutes pass without any outbound peer. The age of its newest block plays no part, except at a restart (section 7): otherwise a network that found no block for a while could not be joined. A locator with no known ID disconnects, because both sides share the genesis block.

`headers`: `request_id: u32 ‖ count: u16 ‖ Header × count`

- With a nonzero `request_id`, it answers that `getheaders`, with `0..=2,000` headers. Exactly 2,000 means there may be more. An ID that is not outstanding disconnects, and so does an answer whose first header does not follow one of the locator's IDs.
- With `request_id = 0`, it announces new blocks, with `1..=8` headers.
- Each header's `prev_hash` must be the `block_id` of the one before it, else the message is malformed.
- A node has at most one `getheaders` outstanding per peer.

**Announcing.** After validating a new best block, a node announces the new headers to every peer that has not shown it knows them, except its temporary one (section 10.1). If a reorganization changed more than eight blocks, it announces only the last header. A receiver that does not know the parent of an announced header sends `getheaders`.

### 7.1 Cheap false chains

Checking proof of work is not enough to make stored headers expensive. Difficulty follows the parent's timestamp, so a false chain can start at genesis, jump forward in time in its first block and then mine at the easiest target. With a genesis target of 2²⁰⁰ and a chain one year old, 188,100 further headers stay at the 2²⁵² cap, about 16 hashes each, or 27 MB of headers `[computed]`. The first false header costs a real proof of work at the genesis target, about 2⁵⁶ hashes in this example. It is paid once and can then be used against every node.

So a node MUST NOT store headers from a peer, beyond the fixed state below, until the chain they form has at least this much cumulative work:

`max(MIN_CHAIN_WORK, work(best tip) − 720 × W(target of best tip))`, not below 0.

**OPEN-3: `MIN_CHAIN_WORK`,** a constant that a release may carry to protect a node syncing for the first time. Working default: 0 on test networks. With 0, the threshold of a new node is 0 too, so this rule does not protect it: it stores a false chain up to the height bound below, and replaces it when another peer shows more work. It only filters what a node downloads. A stale value in old software is still safe, and it must never be set above the work of the real chain.

A node can meet the rule with two passes over the same messages. The method is its own choice, since the wire is the same:

1. **First pass.** Request headers from the fork point and check every header rule, but store none. The rules need only the genesis header, the parent, the last eleven timestamps, the height and the running work. Keep the `block_id` of the last header of each answer. If the peer runs out of headers below the threshold, the sync has failed: forget everything and count it in C22.
2. **Second pass.** Once the threshold is reached, request the same ranges again, each with its kept ID as `stop_id`, and store them. The last header of each answer must have the kept ID. Because each header commits to its parent, a match covers the whole answer. If it does not match, the sync has failed, but the headers whose kept IDs did match stay: the first pass showed that they belong to a chain with enough work. The node forgets the other kept IDs and starts the next sync with another peer, with a locator that begins at the last stored header. While that sync builds on them, the stored headers belong to it and do not count in G21. An honest peer can cause a mismatch by reorganizing between the passes, so it is not disconnected.

The kept IDs have a hard bound. A header at a height above `1 + ⌊(t − genesis time) / 120⌋ + 362,880`, where `t` is its parent's timestamp, needs a target of 1, which nobody can mine (362,880 = 252 halvings of 1,440 blocks each) `[computed]`. A node disconnects a peer that offers a height above that bound with `t = now + 900`. After 50 years it allows 6,756 answers, or 216 KB of IDs per sync `[computed]`.

A hostile peer can also be slow on purpose. After 10 minutes with one sync, the node starts a second one with another peer and lets both run. The leader is the sync whose first pass has checked the chain with more total work so far, and on a tie the earlier leader. Every 10 minutes:

- the leader is kept;
- the other sync is replaced by one with another peer, unless it checked at least twice as many headers as the leader in those 10 minutes, in either pass. A sync that is catching up therefore stays until it leads.

A replaced sync has not failed and does not count in C22. Its peer can be asked again once every other suitable peer has had a turn, and the second place stays empty if there is none. One of the two places is only for peers that the node chose itself, so inbound peers can never hold both.

In a model of a 10-year chain on a 250 kB/s link, one sync alone takes 50 minutes. With this rule it takes 94 minutes when every peer is honest, because the second sync shares the link, and 132 minutes when the first four peers are slow on purpose. Hostile peers that each run just fast enough to replace the one before cost more: 115, 154 and 183 minutes for two, three and four of them. With 25% instead of twice, four cost 604 minutes. One peer that sends a wrong last answer costs 100 minutes in all `[estimate]`. The price of asking for twice as many is that a single leader that takes a third of the link can hold the sync for up to 151 minutes `[computed]`.

### 7.2 Headers from the future

Wave 2 §3.4 defers a block whose timestamp is more than 900 s ahead of the local clock. Its children cannot have an earlier timestamp, so they are deferred too. A node:

- keeps only the header of a deferred block and does not request its body;
- keeps it only if the timestamp is at most 7,200 s ahead, and otherwise drops it;
- when its table is full, evicts the header with the latest timestamp first;
- never adds a deferred, dropped or evicted ID to the invalid cache, and accepts it if it is offered again;
- does not disconnect the peer, because the local clock may be the one that is wrong.

A node MUST NOT adjust its clock from what peers say.

### 7.3 Choices of our node

These are not part of the protocol, and another node can do them differently.

- **Finding out what a peer has.** After its first header sync, the node sends each new outbound peer one `getheaders`, and any peer that announces a header with an unknown parent. The locator starts at its best header. For the temporary peer it starts at the last validated block, because the others may pass on headers and hide the blocks. After the first sync the node does not store what that peer sends (section 10.1). An answer that is not full and reaches the threshold is stored at once. A full one becomes the first answer of a sync. One that ends below the threshold counts as a failed sync (C22, G24).
- **Request numbers.** Each connection has its own count for `request_id`. With one count for all, every peer could see when the node asks another one (section 10.1).
- **Useless answers.** If the node had all headers of an answer before it asked, the answer also counts in C6 and C7. If such answers were full, so that they became a sync, that sync has failed. Otherwise a peer could have the same headers checked again and again. Headers that came from another peer in the meantime do not count. An honest peer on an old branch loses one sync this way. A full first answer without enough work counts in C6 and C7 too if no place for a sync is free, because nothing else would count it. It does not count if its last header is stored by then.
- **Answers that break a rule.** An answer that is malformed or does not follow the locator counts in C6 and C7. One with an invalid header counts as a failed sync, also if it answered the first question to a peer.
- **Inbound peers.** One gets a place for a sync only when no outbound peer can take it. C22 counts inbound and outbound peers of one address apart, so that an inbound peer cannot keep the node from asking an outbound one. In the first header sync it gets none until the node has had no outbound peer for 10 minutes. If an inbound peer disconnects during its sync, the sync has failed. Otherwise it could leave just before the failure and come back.
- **Start.** A node that starts with a recent chain has no first header sync. It asks all its outbound peers at once, so a slow one delays nothing. The chain is recent if its last block is less than 2 h old and an earlier run has ended a first sync (section 8) with the same files. Without the second condition, a restart would end a first sync for which the seeds have not answered.
- **Time.** A sync that reaches C11 has failed.
- **G21.** One header past the limit, the branches with the least work go until 90,000 headers are left. Finding them takes a walk over all headers that are not on the best chain or the validated one, so it must not happen for every header that arrives. A branch that grows by announcements counts too, and loses its own end if it has the least work. While the node has no chain with real work, two branches of 98,000 headers can take turns as the best chain with every two headers. Such a change takes about 0.2 ms, because the list of the best chain on disk follows it only at the next write to the disk or removal of branches. To rewrite the list each time took 360 ms.
- **Announcements.** None are sent during the first sync. After it, the node announces its last block to each new outbound peer, except a temporary one. That peer sends no `getheaders` to a node that has connected to it, so it would learn of a better chain only with the next block.
- **Storage.** The headers are in a database file of their own. In memory are a cache of 32 MiB and, for each header beside the validated chain whose block is stored, its number. So what the node holds does not grow with what peers send (`crates/node/tests/p2p_sync_memory.rs`). Only G21 needs more for a moment: 24 bytes for each header beside the chains while it looks for the branches with the least work. With the headers of 10 years, 2.7 million, the file has 1.1 GB, and opening it takes about a second (`crates/node/tests/p2p_headers_figures.rs`). While `MIN_CHAIN_WORK` is 0 (OPEN-3), hostile peers can make a new node store about three times the height bound: about a million headers in the first year. G21 removes them when the syncs have ended. Removing false chains stops header and block sync meanwhile. With three chains of 362,000 headers, the bound in the first weeks, G21 took 4.2 s and 42 MB more than before, 19 MB of which is the cache. To forget all of the best chain because its first block is invalid took 2.9 s and 3 MB more. For one chain of 3 million headers, about the bound after 10 years, that takes 22 s. A `MIN_CHAIN_WORK` above 0 limits this to headers after the block that reaches it, so to the age of the release.
- **Restarts and failures.** What has changed reaches the disk once a minute, and when the node stops, which also closes the file. A power cut takes back at most the last minute, and the node asks for those headers again. At a start the headers are brought in line with the stored blocks. If the file cannot be read or written, header sync stops, asks for nothing and blames no peer. It goes on after a restart. A damaged file can be deleted: the node takes the headers of its blocks from the block store and fetches the others.

## 8. Blocks

A node requests a block body only if its header passed every header rule, is not deferred, and belongs to a chain with more work than the current best chain. After its first header sync, a new node sends `getheaders` to all its other outbound peers and waits at most 60 s for their answers. Then it requests bodies on the chain with the most work. A chain that is still syncing by then can take over later.

`getblock`: `form: u8 ‖ count: u8 ‖ block_id × count`

- Form `0` asks for full blocks, with `count` in `1..=16`. The answer is one `block` or `notfound` per ID, in order. A node sends a `block` only after it has fully validated it.
- Form `1` asks for one compact block, with `count = 1`. The answer is `cmpctblock` for one of the sender's last 10 blocks, `block` for an older one, or `notfound`. Here too the sender has fully validated the block.

A receiver of `block` SHOULD compute the `block_id` from the first 144 bytes and disconnect at once if it did not request that block, before it reads the rest.

**First sync.** After section 7, a node requests blocks in height order from several peers at the same time. It stays within 1,024 blocks of the last connected one, so that one slow peer cannot make it store an unlimited gap. Bodies that arrive before their parent is connected wait on disk, outside the block archive (G28). If a block misses its deadline, the node disconnects that peer and asks another. A node whose first sync has ended but that is behind, for example after a day offline, follows the same rules until it has caught up.

The serving node counts each `getblock` in C7, after the first 1,000 at 50 a second. So a syncing node SHOULD ask for several blocks at once. This node gives a peer another request only when 8 of its 16 places are free. If the window has room for fewer than 8 blocks while the lowest one waits for the store, it asks nobody until the store has made room. With one block in each request, a chain of very small blocks arrived at 50 blocks a second from each peer `[measured]`.

The *block time* is 2,097,152 bytes times the number of peers asked at once, divided by the measured download speed of the whole node. The node measures the speed only while the stall rule is not waiting for a peer, so that a stall cannot lower it. In a catch-up of up to 160 blocks, the stall rule waits from the start. Until the node has measured for at least 1 s, the stall time is therefore 94 s, the C3 deadline for a full block, and the node does not ask fewer peers. On a slow line, the node asks fewer peers at once, so that the block time is at most 47 s, half of the C3 deadline for a full block. It does so only once more than half of the peers it asked have each needed more than 47 s for one block, so that small blocks or a few slow peers do not cause it. It always asks at least one. Without this, ten full blocks at once would miss that deadline below 1.8 Mbit/s `[computed]`. If the total speed falls when it asks fewer peers, the line is not the limit, and it asks more again.

A node replaces an outbound peer that sets `FULL_HISTORY` and answers `notfound` for an old block, if it knows another address to try. That peer has probably reached G25.

The deadline alone is too weak: a peer that holds 16 blocks may take 1,054 s `[computed]`, and the window cannot move past the lowest missing block. So when G7, and not merely G6, prevents the next request, the node:

1. asks another peer for the lowest missing block at once, even if this exceeds G6 by one. `notfound` counts as an answer: the node asks elsewhere, and steps 2 and 3 do not apply;
2. gives the peer that held it only one block at a time, until it has delivered everything it owes;
3. disconnects that peer if it delivers no requested block within the stall time.

The same steps apply when nothing is left to request but blocks are still missing, which is the end of every sync.

The stall time starts at 2 s, doubles with each such disconnect up to 64 s, and falls by 15% with each connected block, down to 2 s. It is never less than twice the block time, and never less than 20 s when nothing is left to request. Slow but honest peers therefore get more time when the whole connection is slow. A block that has arrived from any peer no longer counts in G6. The rule does not start when only G6 is full, because that is normal in a healthy sync.

In a model with ten peers that upload 20 Mbit/s each and a 100 Mbit/s link `[estimate]`:

| Blocks, all full | Honest peers | Four silent peers | Four silent peers, no stall rule |
| --- | --- | --- | --- |
| 5,000 | 844 to 846 s | 890 to 909 s | 6,664 to 10,143 s |
| 720, one day offline | 126 to 130 s | 175 to 193 s | 1,070 to 3,179 s |

The model knows the speed of the link. With peers of equal speed, it then dropped honest peers only on links below about 3.6 Mbit/s, where the node asks fewer than ten peers and the second request adds one more. A real node has measured nothing at first and asks ten peers, so below 1.8 Mbit/s it can drop those ten, or twenty in a short sync. For 150 blocks at 1 Mbit/s that takes 2% to 8% longer. On lines of 1 to 5 Mbit/s, the second request at the end of a sync adds up to 12% to 300 blocks.

On a slow line, peers that stay silent would soon hold all of the few places, because the C3 deadline ends only the connections of peers that send. In the model, two silent peers stopped a sync at 0.75 to 0.9 Mbit/s for more than a day. So while a node asks fewer than ten peers, it also disconnects a peer that owes blocks and has delivered none for 104 s: the 94 s of C3 for a full block, and 10 s more. Only a delivered block starts this time again. A `notfound` stops the clock while the peer owes nothing, and does not reset it, or a peer could answer `notfound` every 90 s and keep its place for good. With two to four such peers among ten, 300 full blocks at 0.5 to 1.2 Mbit/s then take at most 17% longer than the line needs `[estimate]`.

A sync is expected to finish from about 0.4 Mbit/s on. Below about 0.36 Mbit/s it does not finish if all blocks are full, even with honest peers, because the second request at the end halves the speed and neither copy arrives in time `[estimate]`. C3 alone needs about 0.18 Mbit/s for one full block `[computed]`.

**New blocks.** Once a node has caught up, the stall rule no longer applies. If a requested block at the tip has not arrived after 20 s, the node also asks another peer, and again after each further 20 s.

### 8.1 Compact blocks

This follows the idea of Bitcoin's [BIP 152](https://bitcoin.org/bip/152), with our IDs and fixed-width counts. A full Testnet v0 block of one coinbase and 247 spends, each with one input and one output (wave 2 vector `W-1`), needs 1,693 bytes when the receiver already has every spend `[computed]`.

`cmpctblock`: `Header ‖ nonce: u64 ‖ tx_count: u16 ‖ full_count: u16 ‖ (index: u16 ‖ Transaction) × full_count ‖ short_id × (tx_count − full_count)`

- `1 ≤ full_count ≤ tx_count ≤ 4,096`. The indexes increase strictly, and the first is `0`, because the receiver can never have the coinbase.
- Short IDs cover the other transactions in block order. Each is the first 6 bytes of `SHA3-256("PQR-P2P-SHORTID" ‖ block_id ‖ nonce ‖ wtxid)`, an 87-byte input.
- The sender picks a random `nonce` for each block, so that nobody can prepare colliding transactions ahead of time.

**OPEN-4: the short-ID function.** SHA3-256 adds no new primitive but costs one Keccak permutation per mempool transaction for each compact block. BIP 152 uses the faster SipHash-2-4. This needs a measurement with a full mempool.

`getblocktxn`: `block_id ‖ count: u16 (1..=4,095) ‖ index: u16 × count`, with indexes strictly increasing and below `tx_count`.

`blocktxn`: `block_id ‖ count: u16 ‖ Transaction × count`, exactly the requested transactions in the requested order. Another number of transactions disconnects.

The receiver:

1. checks the header as in section 7, including proof of work, before any other work on the message;
2. matches the short IDs against its mempool. If two of its transactions match one short ID, it treats that one as missing;
3. requests what is missing with one `getblocktxn`;
4. rebuilds the block and checks both header roots. If they do not match, it requests the full block with form `0`. A short-ID collision can cause this, so it does not disconnect the peer. The full block then settles it.

A sender answers `getblocktxn` for its last 10 blocks, which it keeps in memory (G26). They include a block that it has pushed and not yet validated. For any other block it sends `notfound` of kind `2`. The limit stops a small request from causing a large disk read.

**Pushing.** `setrelay` with mode `1` asks a peer to push `cmpctblock` for each new block without announcing it first. Mode `0`, the state of a new connection, undoes it, and a push that crosses with it is still accepted for 60 s. While a peer may push, a node sends it no `getblock` with form `1`, and while such a request is outstanding, no `setrelay` with mode `1`. Otherwise a push that crosses with the request could not be told from its answer. It asks with form `0` instead.

The receiver:

- selects at most three peers, normally those that recently delivered new blocks first. At least one is a peer it chose itself (outbound);
- uses each push of a block it does not have yet, up to three peers at once (G9). The first peer to push gets no exclusive right to deliver, because it could then delay the block by staying silent;
- drops every push that it does not use, and charges it to C6 and C7. That is so if it already has the block or knows that it is invalid, if the parent is unknown, if the same peer already pushed it, or if its chain does not have more work than the best one;
- deselects a peer whose push did not rebuild, or whose `blocktxn` took more than 20 s.

The sender may push before it has fully validated the block, but only if it has fully validated the parent, checked every header rule, holds the whole body, and checked that both roots match. A peer is therefore not disconnected for pushing a block that later turns out to be invalid. It is disconnected if the header is invalid.

**OPEN-5: sending likely-missing transactions early.** When nodes hold different transactions, as in a fee spike, a compact block needs an extra round trip. A sender could include more full transactions, or erasure-coded repair data. The [comment on #86](https://github.com/post-quantum-reserve/core/issues/86) asks for a comparison after [#504](https://github.com/post-quantum-reserve/core/issues/504). Working default: include only the coinbase, and accept what fits the 262,144-byte limit.

### 8.2 What a bad block means

Wave 2 §3.4 fixes when an ID may be cached as invalid. This table adds only what happens to the peer.

| Event | Block ID | Peer that sent it |
| --- | --- | --- |
| Header breaks a rule that does not depend on the clock | Permanently invalid | Disconnect |
| Body does not decode, or does not match the roots, in `block` | Not cached. Ask another peer | Disconnect |
| Compact block does not rebuild to the roots | Not cached. Request the full block | Keep, but deselect |
| Body matches both roots and breaks a consensus rule, in `block` or in a compact block requested with form `1` | Permanently invalid, with descendants | Disconnect |
| The same, from a pushed compact block | Permanently invalid, with descendants | Keep |
| Timestamp more than 900 s ahead | Deferred (section 7.2) | Keep |
| Local disk, memory or worker failure | Retry later | Keep |

The invalid cache needs an entry only for a header that passed proof of work. A header that fails proof of work is cheap to check again, and caching those IDs would let anyone fill the cache for free.

### 8.3 Choices of our node

These are not part of the protocol, and another node can do them differently.

- **Two threads of work.** The connections only check that a block belongs to its header, and put it on disk. One thread then gives the blocks to the store in height order, which checks them. So a slow check never holds up a peer. The bodies on disk (G28) are deleted at every start, and requested again.
- **End of the first sync.** The first sync ends when every block of the best known chain is connected, and seeds of three different operators have each answered `getheaders` with all they have. If the list has fewer operators, all of them must have answered. After 33 minutes, counted from the first answer of any outbound peer, the node no longer waits for the seeds. By then it has tried each of them twice (section 10.1). Otherwise one seed that shows no headers, or a few, could end it at once, and with it the protection of section 10. Until it ends, the node answers `getheaders` with nothing and announces nothing. Then it announces its last block to the peers that do not have it. A node that has had no outbound peer for 10 minutes answers and announces from then on. Otherwise the first nodes of a network would wait for each other.
- **Caught up.** The node counts as behind again once it lacks more than 16 blocks of the best chain. Until then it follows the rules for new blocks.
- **New blocks.** If only inbound peers were asked for a new block and an outbound one has it too, the node asks that one after 2 s, not 20 s. Otherwise an attacker could announce every block first and delay each one by 20 s.
- **Stall time.** It is at most 94 s, because C3 ends the connection by then anyway. The rule watches one block at a time, the lowest missing one, and starts again when that changes.
- **Speed.** All bytes from peers count, also those of a block that is still arriving. The speed during a stall is kept apart, as a lower bound. The node uses it only while it has measured nothing else for 1 s, as in a short catch-up. In a model of a 0.5 Mbit/s line, a short catch-up did not end without it, because the node asked too many peers each time and dropped them all.
- **Fewer peers.** The node tries that for 60 s. If the speed has then fallen by more than half of what slow peers would explain, it asks ten again and does not try for 10 minutes.
- **`notfound`.** The node does not ask that peer for the same or a later block for 10 minutes, unless the peer sends a header of that height or a later one.
- **Own failures.** After a failure of its own disk, the node waits 10 s before it tries again, and blames no peer.
- **Blocks being checked.** While the node checks a block that has arrived and writes it to disk, it asks nobody else for it.
- **Compact blocks.** The node pushes a block as soon as its body matches the header, if it is the next one after the validated chain. A peer that got it this way gets no announcement. The thread that gives blocks to the store also rebuilds compact ones, so that only one at a time takes the memory of a full block. The node asks for a compact block with form `1` only if it has a mempool, and only for the block after its validated chain. After a restart it has no recent blocks in memory. It then answers form `1` with the full `block`, and `getblocktxn` with `notfound`, until new blocks have come.
- **Who pushes.** Each peer that delivers a new block goes to the front of the three. If none of them is outbound, an outbound one that has the validated tip joins them. A peer whose push was of no use, or that took more than 20 s, is not selected again for 10 minutes. The 20 s count from the push, also if the node has to request the full block, and also if another peer brings the block first. While the node is behind, it selects nobody. Without a mempool it selects nobody either, because three pushes would then bring nearly the whole block three times.
- **G25.** A day is a fixed period of 24 h that starts with the node. The whole answer is counted before it is sent, so that many at once cannot exceed the limit. A block counts as 2 MiB, the longest one, until it is sent, so that the node reads no block from its disk for a peer that may not have it. What was not sent in the end is given back. Otherwise peers could use up the limit for everybody by asking and leaving. `notfound` does not count, because C7 pays for it.

## 9. Transactions

- A node announces a transaction with `txinv`, by `wtxid`, after accepting it into its own [mempool](./mempool.md). It never announces one to a peer whose `flags` bit 0 is clear. A parent that is in no block yet MUST be announced before its child, and without the parent the child is not announced.
- The receiver asks with `gettx`, from one peer at a time, and also asks another announcer after 60 s. It prefers outbound peers and otherwise picks at random, so that announcing first gives no control. If only inbound peers have announced a transaction, it waits 2 s for an outbound one.
- The answer is one `tx` per ID, in order, or `notfound`. A node serves only transactions that it announced on that connection. Otherwise `gettx` would reveal what is in its mempool.
- `feefilter` asks the peer not to announce transactions below a fee rate, counted over the weight of wave 2 §4.5. It is a request, and a transaction below it is no offence.

The receiver checks in this order, so that the expensive step comes last: size, decoding, whether the inputs exist and are mature, whether each witness key matches its coin (wave 2 §4.4 step 1, one hash per input), the fee and the other limits of the mempool, the verification budgets C16 and G16, then signatures. Without the key check before the budget, anyone could spend the budget on coins that are not theirs.

| Result | Action |
| --- | --- |
| Does not decode, or a signature is invalid | Disconnect |
| Input unknown, valid only in one of the two blocks after the next, or too much connected to it for now | Keep in the orphan pool within its limits |
| Input already spent, a wrong key, below the fee floor, valid only later than that, or over a policy limit | Drop. A wrong key costs the node one hash, and the sender the bytes (C21) |
| A verification budget is used up | Keep it waiting (G15), and request nothing more from this peer until it is checked. A budget is used up when nothing is left in it, so one transaction can take it below zero |

Two transactions can share a `txid` and differ in their signatures. The mempool holds one per `txid`, so a node must not treat a second `wtxid` as proof of misbehaviour.

**OPEN-6: the largest relayed transaction.** Consensus allows one transaction to fill almost a whole block. Relaying those makes attacks cheaper, and refusing them means their senders must reach a miner directly. Working default: 262,144 bytes, one eighth of a block, which fits 33 inputs with one or two outputs `[computed]`. The mempool also limits the weight, to 265,000 ([section 2](./mempool.md#2-what-a-node-keeps)).

**OPEN-7: mempool policy.** Replacement by fee, eviction order, and relaying a parent and child together change what gets relayed, not the message format. [Waiting transactions and fees](./mempool.md) has working defaults for them.

**OPEN-8: saving announcement bandwidth.** Set reconciliation (Minisketch as in BIP 330, or rateless IBLT) sends less than announcing every ID to every peer. At about 1.94 transactions per second, full announcement costs about 62 bytes per second per link `[estimate]`, so version 1 announces every ID.

**OPEN-9: hiding where a transaction came from.** Working default: announce to each peer after a random, exponentially distributed delay with a mean of 2 s for peers the node chose and 5 s for others. All inbound peers hear the same at the same moments. Every 10 minutes each peer hears again of the next 1,000 waiting transactions, whoever made them ([mempool](./mempool.md) section 7), so that a lost one is repaired without a sign of its maker. Otherwise somebody with many connections could take the earliest of many delays, which says more about when the node got the transaction. The order of the IDs in a `txinv` must not show the order of arrival either. Dandelion-style routing hides more, but adds states and failure cases.

## 10. Finding peers

`addr`: `count: u16 (0..=1,000) ‖ entry × count`, where an entry is:

`last_seen: u64 ‖ services: u64 ‖ net: u8 ‖ len: u8 (1..=32) ‖ address: len bytes ‖ port: u16`

| `net` | Network | `len` |
| --- | --- | --- |
| `1` | IPv4 | 4, in network order |
| `2` | IPv6 | 16, in network order |

A wrong `len` for a known `net` is malformed. An entry with an unknown `net` is skipped and not passed on.

**OPEN-10: Tor and I2P.** They would hide a node's location, but their own cryptography uses elliptic curves today. The node would hold no such code, since it only talks to a local proxy, yet its privacy would rest on it. Until this is decided no number is assigned.

Rules:

- `getaddr` may be sent once per connection, by the side that opened it. Any other `getaddr` is ignored. The answer is one `addr` with a random sample of at most 1,000 known addresses, without those last seen more than 30 days ago. A node reuses the same sample for 24 h, so that repeated requests do not map its whole table. A sample with fewer than 1,000 entries may be topped up once an hour. Otherwise a node that is asked just after its start would answer with nothing for a day.
- A node may send its own address in an `addr` with one entry. It does so at most once in 24 h per connection.
- A node sends no `addr` to an inbound peer whose `hello` had bit 0 of `flags` clear, except as the answer to `getaddr`, because the peer may use that connection for blocks only. It drops every `addr` from a block-only or temporary peer of its own.
- A receiver looks only at an `addr` of at most 10 entries for passing on. It passes an entry on to two other peers if the address is new to its table, or if `last_seen` is at least 20 h later than the value it holds. It does not if `last_seen` is more than 30 days ago, or if it has passed that address on in the last 20 h (G27). Without this stopping rule, one announcement doubles at each hop until every link has used up C8.
- A connection changes nothing that the node tells others about the address of its peer. `last_seen` and `services` stay as others claimed them. The node sets both when the connection to a full peer of its own ends, and never for a block-only or temporary one.
- `last_seen` is a claim. A receiver limits it to its own current time and never treats it as proof.
- Addresses that cannot be public (loopback, private, link-local, multicast) are dropped on public networks.

**The first peers.** A new node needs some address from outside the protocol. Decided for the first testnet: each release carries a list of *seeds*, and the operator of a node can replace it. There are no DNS seeds by default. Any list gives its maintainers influence over new nodes, and any list goes stale.

- The list has at least five seeds, in different address groups (section 10.1) and run by different operators who expect to keep their addresses. Each entry holds the IP address, the port, the seed's operator and its network number (ASN). If an operator's own list names none, each of its seeds counts as run by somebody else. The list carries its date.
- During its first sync, a node keeps outbound connections to listed seeds of at least three different operators. Three address groups are not enough, because one bad seed can hand out addresses in many groups. Until then the node leaves places free for seeds it could not reach, and connects to no other address in the address group of a seed, because anyone can rent an address next to one. After the first sync it may replace these connections, so that seeds keep free slots.
- For its other outbound connections, a node first picks a source at random, each with the same chance: the list, the address table (section 10.1), or a connected peer that the node chose itself and that sent it addresses. Then it picks an address from that source, or another source if there is none it could connect to now. From a connected peer, only an `addr` of more than 10 entries counts, which is its answer to `getaddr`. A short one may hold what strangers sent it, and they would push that answer out (G30). An address from an inbound peer can be picked only through the table, which limits how much one group of senders can fill. Otherwise an attacker could buy chances by opening connections. This does not stop a flood through honest nodes, which pass made-up addresses on under their own address group: after hours of it, most of the untried part of the table and nearly all of a fresh `getaddr` answer can be made up. Only C8 slows that down.
- A node never drops the entries of its list, not even when a handshake seems to show that a seed is the node itself, because anyone on the network path can fake that. It asks one of them at random times whether its peers hide blocks, and before any other address when no new block arrives (section 10.1).

These connections are not authenticated. Someone who controls all of a node's traffic can pretend to be every seed, which is why section 10.2 has warnings.

**OPEN-11: authenticating the first peers before Mainnet.** The first testnet uses no signing keys. Old releases stay in use for years, and someone else can rent a cloud address that a seed operator gave up. Two answers are possible: each operator signs a seed list offline, with an expiry date and a key that the release carries, or every operator promises to keep the seed's address for the long term. A signed list fits in a new message after the handshake, and does not fit in `hello` or `feature`. A release that is already out never gains this protection.

### 10.1 Choosing connections

An attacker who controls all of a node's connections can hide the real chain from it. Working defaults:

- Eight outbound connections that carry everything, plus two that carry only blocks (`flags` bit 0 clear) and whose connections nobody can find out from what the node passes on (section 10).
- Each outbound peer is in a different address group: /16 for IPv4, /32 for IPv6. A private test network, whose nodes often share one group, may drop this rule. **OPEN-12:** grouping by network operator (ASN) is stronger, but needs a map that somebody has to publish and update.
- The address table has separate parts for addresses only heard about and addresses that worked. The slot of an address depends on a secret key, its group and, if only heard about, the group of the peer that sent it. One source can then fill only a small part of the table. To pick from the table, a node first picks one of the two parts, each with the same chance, and then an address in it.
- In our node the parts have 1,024 and 256 buckets of 64 slots, and an address has at most one slot. Senders in one address group directly reach at most 64 buckets of the first part, and the addresses of one group at most 8 buckets of the second. A new address replaces only one that never worked and was last seen more than 30 days ago. After three failed attempts in a row an address is forgotten, but not within 7 days of its last handshake. An attempt does not count if no other outbound peer is connected when it fails, or if nobody answered it and none was connected when it began.
- A node waits a random 16 to 32 minutes before it tries the same address again, and makes at most 11 attempts in 10 s. If it came back sooner, a busy node would drop it before others (section 11.3). Because the time is random, somebody who pushed it out there does not know when to do it again. If nobody answered the attempt, and the node had no other outbound peer when it began or when it failed, its own line may have been down. It then tries again after a minute. The other node has not counted such an attempt. On a private test network, where nobody pushes it out, a node also tries again after a minute if it loses its only outbound peer.
- The two block-only peers are saved at shutdown and tried first at the next start. During a first sync, one in the address group of a seed waits. One that fails is given up, unless the attempt does not count (see above). If it is tried again after a minute, its place stays free until then.
- When inbound slots are full and a new peer finishes its handshake, a node keeps at most 32 peers in their first minute, the new one included. If there would be more, one of those goes (section 11.3). Otherwise the node drops one of the older peers. It first protects four each by most recent useful block, most recent useful transaction, lowest ping, and longest connection, in this order. Among the others, it then drops the newest peer from the group with the most of them.

**Peers that hide blocks.** Honest peers leave at some time and hostile ones do not, so an attacker with enough addresses gets all ten lasting places in the end. The node therefore compares chains with the eleventh peer, the *temporary* one of G2.

- **When.** It opens the temporary connection when its newest block has a timestamp more than 30 minutes old. Each node adds a random 0 to 2 minutes, which it draws once at its start. Otherwise all nodes would ask the seeds in the same second. Old blocks that arrive now do not put this off. During the first sync all blocks are old, so there only their arrival counts. With honest mining on schedule and fresh timestamps, 30 minutes without a block happen by chance about 3 times in 10 million blocks `[computed]`. After the first sync, the node also opens it while blocks arrive, at a random time 10 to 110 minutes after the last one ended. Without a lasting peer it opens none: there is nothing to compare, and the check would use up an address that the node needs for a lasting peer.
- **To whom.** A random seed that it is not connected to. The seed may be in the address group of another outbound peer, so that hostile peers next to the seeds cannot prevent this check. If no seed can be reached, or the node may not try any of them again yet, it takes an address that worked before, and only then a new one, because an attacker can fill the other sources more easily. If a connection ends without an answer, the node tries another address at once. After an answer it waits at least 10 minutes, and no longer than that if somebody other than a seed answered.
- **What it asks.** One `getheaders` from the last validated block (section 7.3). It sends no `getaddr`, no addresses and no `getblock`. A temporary peer gives blocks only after it has become a full one.
- **What the others see.** Nothing. If they noticed a check, they would pass the blocks on just in time. So after the first sync, nothing that arrives on a temporary connection may change what any other peer gets. This matters because anyone can put questions to the node, and can have an honest peer of the node send it something:
  - A node names its best header in the `getheaders` that follows an announcement with an unknown parent. So it checks the headers in the first answer of a temporary peer and keeps only their number and the work of that chain. It ignores what that peer announces and starts no sync with it.
  - A node passes addresses on, and an address that only the temporary peer can have sent would show the check. Someone who gives a seed made-up addresses would see one within seconds. So the node drops every `addr` from a temporary peer, and `last_seen` does not show when a check has ended.
  - The node asks no other peer for a block that only a temporary one has shown. It requests no transaction from a temporary peer, and announces none to it. Otherwise it would pass on a payment that the hiding peers have kept from it, or a payment that they have made for this node alone would show up elsewhere.
  - In the other direction, the node does not announce its blocks to a temporary peer. A stranger could find a block there that hostile peers have made for this node alone.

  Once the peer is a full one, none of this applies, and the node asks it again like the others.
- **What counts as hidden.** The first answer shows a chain with more work, and the validated chain still has less 2 minutes later, plus 5 s for each block in that answer that was missing. The lasting peers had that time to pass the blocks on. The node measures it with its own clock, so no timestamp matters. The 5 s give a node that was offline time to catch up. The rule applies only after the first sync, and only to full peers that were connected when the answer came.
- **What follows.** If the temporary peer is still there, it becomes a full one and gets a `getaddr`. An outbound peer in its address group leaves, and if there are still nine full peers, a random one of the suspects leaves too. If the temporary peer has gone, a random suspect leaves, unless a full place is free already. For the next 24 h the node acts as if no block arrived: it checks again 10 minutes after each check, and a free full place goes to a seed first.
- **When it ends.** At once if the peer's chain has no more work than the validated one, and as soon as the missing blocks have arrived. Otherwise 10 minutes after the attempt, except that C11 limits a header sync during the first sync.

A block does not count as missing here if the node has received it but not checked it yet, or has found it invalid.

Only one of the suspects leaves, because the proof can be forged: a hostile seed that also mines can show a block that it kept to itself. If all suspects left, that seed could empty the node's full places at will, and other hostile peers would fill them sooner. As it is, the seed gets one full place, and the node checks more often for a day. The miner risks a block for that, and it works on the nodes that ask this seed until the real chain has caught up: about 25 of 10,000 on average `[computed]`. A node whose network stalls for 2 minutes just after the answer can raise a false alarm, at the same price.

**What this buys.** In a model, the attacker has addresses in 20 groups, supplies nine tenths of what honest nodes answer to `getaddr`, and honest connections last 24 h on average. While hostile peers hide something, a stranger asks the node every 5 s for its best header, others have honest nodes pass on made-up addresses, and the hostile peers pass everything on as soon as they notice a check. The model runs our finder and header sync, 100 times for 30 days each (`crates/node/tests/p2p_takeover.rs`). The attacker holds all ten lasting places after about 2.3 days in the median, or 0.5 to 0.9 days if seeds drop lasting connections or four of them are hostile. These rules do not change that. But hiding blocks then works only until the next check `[estimate]`:

| What the attacker does with all ten places | Blocks hidden at most for | More than 10 min behind | Seeds asked per node and day |
| --- | --- | --- | --- |
| There is no attacker | 0 min | 0% | 24 |
| Pass on nothing, or one old block every 29 min, or headers without blocks | 35 min | 0.5% of the time | 75 |
| Pass on each block 10 min late | 10 min | 0% | 75 |
| Pass on each block 20 min late | 20 min | 0.8% | 74 |
| Show blocks of their own, mined with a tenth of the real hashrate | 112 min | 0.7% | 74 |
| The same, and seeds drop lasting connections after a minute | 113 min | 3.0% | 95 |
| Blocks of their own, and one of the five seeds is hostile | 171 min | 0.8% | 75 |
| Blocks of their own, and four of the five seeds are hostile | 8 h | 1.7% | 50 |
| Blocks of their own, and no seed can be reached after the first sync | 168 min | 0.5% | 0 |

Each time, the attacker loses a place to an honest peer. So one who hides blocks, or delays them by 5 minutes or more, holds all ten places for only 1% to 2% of the time. If seeds drop lasting connections it is about 16%, but the node is then only 6 minutes behind on average. Before these rules, one old block every 29 minutes was enough to keep a node behind for days.

**What it does not stop.** An attacker who holds each block back for less than 2 minutes, about the time between two blocks, is never found out and keeps all ten places. The node is then 0.7 minutes behind on average. If all seeds are hostile, no check helps, and only the warnings below are left. An attacker with thousands of addresses can also keep seeds out of reach for part of the time, and with more than 20,000 in enough networks all the time (section 11.3). Nodes that worked before then answer the checks. If hostile peers prepare for that and leave after 2 minutes each for the first 4 days, many of those nodes are theirs, and the node is more than 10 minutes behind for 2.3% of the time instead of 0.5% `[estimate]`. A hostile seed that is asked can tell the others that the next check is at least 10 minutes away. Whoever can watch the network traffic of the node sees every check, and can pass the blocks on in time. Someone who holds nearly all inbound places of a seed sees that a node has connected to it, but not which one. That helps only in a network of a few nodes.

**What it costs.** With 10,000 nodes and five seeds, each seed gets a check about every 2 s, or six times as many if all nodes have found hidden blocks. If no block arrives anywhere for 30 minutes, it gets about 17 per second for 2 minutes `[computed]`. A check is a handshake and one `getheaders`. Each seed sees the address of each node about once in five hours. The testnet should measure how long honest connections last and how full the seeds are, because the model only assumes both.

### 10.2 Warnings about a hidden chain

An attacker who controls all of a node's connections can show it the real chain up to some block, let the timestamps jump forward, and then mine easy blocks. If the false chain leaves the real one at a release 30 days old and ends today, it costs this much, in real blocks at the difficulty of the release day `[computed]`:

| Days of blocks missing | 30 (all) | 20 | 10 | 6 | 0 |
| --- | --- | --- | --- | --- | --- |
| Cost in blocks | 1.0 | 3.0 | 66 | 261 | 2,081 |

If the network has grown since the release, the attack is cheaper by the same factor. An attacker can also show the real chain up to a few days ago and jump from there. Hiding only the newest blocks costs nothing.

So once its first sync has ended, a node warns its operator while any of these is true:

| Warning | True when |
| --- | --- |
| Difficulty | The target that a block on top of the newest block would need (wave 2 §3.3) is more than 8 times the lowest target since the release's reference block, that block included |
| Age | The timestamp of the newest block is more than 3,600 s behind the local clock |
| Gap | Among the last 10,080 blocks, two consecutive ones have timestamps more than 7,200 s apart, and both are at height 10,080 or above |
| No seed | The first sync ended at least 6 h ago, and the node has had no connection to a seed for the last 6 h |
| Seeds | Seeds of fewer than three different operators completed the handshake and answered a `getheaders` during the first sync |
| Old list | The date of the seed list is more than 12 months ago |

"Newest block" means the tip of the best chain. The release carries the height and `n_bits` of its reference block, a recent block on the real chain. The difficulty warning looks at the next block because a block's target depends on its parent's timestamp: the block that jumps forward in time still has a normal target, and only the one after it is easy. The lowest target is taken over that `n_bits` and all later heights on the node's best chain. If the operator replaced the list, the last two warnings use the operators and the date in the new one. If it names none, the node says so once and drops both warnings.

**Launch.** The genesis target is too hard on purpose ([wave 2 §6.2](../rfcs/specs/wave2-tier1-consensus.md)), so an honest chain would soon set off the difficulty warning if genesis were the reference. A release from before height 10,080 therefore names that height as its reference, with the `n_bits` expected once the difficulty has settled: `compress(min(2²⁵², F_safety × expand(GENESIS_NBITS)))`. At constant hashrate and a start 10 times too hard, block spacing is within 1% of 120 s by then `[computed]`. This has three effects:

- Blocks are slow in the first days, so the age warning fires honestly, about 4 times in the simulated launch. Gaps of more than 2 hours are normal then too, in 8% of launches at the expected hashrate and in 88% at half of it. The gap warning skips those heights, and never fired in 200 launches each at a tenth of the expected hashrate or more `[estimate]`.
- With a start 10 times too hard, the difficulty warning cannot fire on any chain before day 12.6, because a target at most doubles every two days `[computed]`. Until then, and until the gap warning starts, a node has little protection against a hidden chain.
- If the real hashrate is an eighth of the expected one or less, an honest chain sets off the difficulty warning: at an eighth it is on about half of the time from about day 25, and at a tenth it stays on from about day 17 `[estimate]`. A release with a later reference block ends that.

A warning never rejects or delays a block, never disconnects a peer and never changes which chain is best. A node exposes the active warnings as one status value, so that wallets and exchanges can pause payments. It always shows the height, ID, timestamp and total work of its newest block, so that people can compare them over another route. On a test network, nothing pauses by default.

**What they buy.** The cheapest false chain that sets off neither the difficulty nor the age nor the gap warning, searched over every point where it can leave the real chain, in real blocks at constant real difficulty `[computed]`:

| False blocks shown | 1 | 6 | 30 | 100 | 720 | Any number |
| --- | --- | --- | --- | --- | --- | --- |
| Without the gap warning | 1.0 | 1.6 | 4.6 | 13 | 77 | At most about 260 |
| With it | 1.0 | 5.6 | 20 | 35 | 101 | At most about 300 |

If the real difficulty has risen since the false chain left the real one, these costs fall, at most by the same factor `[computed]`. After a fourfold rise in hashrate 3 to 7 days ago, 100 false blocks cost 10 to 16 real ones. Such a chain can hide at most about 6 days of blocks. The first false block always costs one real block, so the warnings do not replace waiting for an amount of work that fits the payment.

**False alarms.** Simulated for 60 days after the hashrate of an honest chain falls and stays down, 400 runs each `[estimate]`:

| Hashrate falls to | Difficulty | Age | Gap |
| --- | --- | --- | --- |
| No fall | Never | Never. 1 in 10¹³ per block | Never. 1 in 10²⁶ per block |
| 40% | Never | In 1 run of 400 | Never |
| 20% | Never | In 20% of runs | Never |
| 10% | Always, after about 10 days | In 98% of runs, about 4 times | In 9% of runs |
| 5% | Always, after about 7 days | Always, about 17 times | In 88% of runs, about twice |

On a small testnet, one large miner leaving can cause the last two rows. The gap warning then stays on until 10,080 more blocks have passed, about 14 days at normal spacing, and the difficulty warning until the hashrate recovers or a release has a later reference block.

**Limits.** When the lowest target is 2²⁴⁹ or more, the difficulty warning can never fire, because no target exceeds 2²⁵². The warnings also do not stop an attacker who cuts a node off and has a good part of the real hashrate. An attacker with 10% who starts at the real tip sets off the age warning after about 5 hours, or 12 hours if they date every block 900 s ahead, as wave 2 §3.4 allows. If they first hide 2 to 4 days of blocks, which takes 6 to 9 hours of their own mining without a long gap, they stay silent for 5 to 8 days. With 20% from the real tip, nothing fired in a typical run of 120 days `[estimate]`.

## 11. Limits for untrusted peers

These follow lesson [`L-261222-xsbe`](../lessons/entries/L-261222-xsbe.json): a limit per message is not enough, because a peer can repeat valid messages forever or send them one byte at a time. Three kinds of limit are used:

- **Memory and entries** have a hard total for every path, per connection and for the node.
- **Traffic that brings nothing useful** has a rate for each peer. For inbound peers the budgets C6, C7, C8, C16, C21 and C22 belong to the address (one IPv4 address, or one IPv6 /64), not to the connection. Several connections share them, and a new connection within an hour continues where the last one stopped (G29). `tx` answers and failed header syncs also have node-wide limits (G23, G24). C6, C7 and C8 have none: an attacker with many addresses gets one budget for each.
- **Useful data has no lifetime total:** blocks and headers on a chain with enough work, and transactions that enter the mempool. The first two cost their sender proof of work and the last a fee.

A limit shared by several peers can itself be a weapon, if hostile peers use it up and honest ones wait. So every shared limit either reserves a part for peers the node chose itself, or says who is replaced when it is full. An attacker with enough addresses in enough networks can still crowd out inbound peers. The node then relies on the peers it chose itself.

**What counts.** A memory limit counts what the data occupies once parsed, including container overhead, not its length on the wire. The budget is passed to the code that reads the data, which checks it before allocating. In our node, the worst full block we built takes 4.7 times its length while it is decoded and 6.2 times while it is checked against its header. Lists of the smallest transactions take up to 22 and 36 times (`crates/node/tests/p2p_memory.rs`).

**Tests.** Every row needs a test at exactly the limit, which passes, and one past it, which has the listed effect. Each memory row also needs a test that measures peak memory at the limit. Time limits use a controllable clock. Each limit also needs a test in which every peer is honest, at realistic speeds, that shows how often the limit acts. A limit that often acts on honest peers needs a new value or trigger, whatever it does against an attacker. A row without these tests is not implemented.

**OPEN-13: the values.** None is measured. Slice N4 should run them against sync, connection churn and hostile peers on the reference host, and correct this table.

### 11.1 Each connection

| ID | What is limited | Limit | One past it |
| --- | --- | --- | --- |
| C1 | Payload of each message type | Section 5 | Disconnect before reading it |
| C2 | Payload of an unknown type | 65,536 bytes | Disconnect before reading it |
| C3 | Time for one frame, receiving or sending | `deadline(length)` | Disconnect |
| C4 | Time for the whole handshake | 30 s | Disconnect |
| C5 | `feature` frames | 32 | Disconnect |
| C6 | Payload bytes received without being asked for, all types together | 1 MiB burst, then 16 KiB per second | Stop reading until the budget refills |
| C7 | Frames received without being asked for, all types together | 1,000 burst, then 50 per second | Stop reading until the budget refills |
| C8 | Addresses processed | 1,000 burst, then 1 per 10 s | Drop the extra entries |
| C9 | `getaddr` received | 1 | Ignore |
| C10 | `getheaders` outstanding | 1 | Do not send |
| C11 | Time for one sync through section 7.1, both passes | 10 min + `deadline(2 × 144 × most headers the height bound allows)` | Drop its state and use another peer |
| C12 | Full blocks requested and not yet received | 16 | Do not send |
| C13 | Time for a set of outstanding requests | `deadline(sum of their maximum answers)` | Disconnect |
| C14 | Transactions requested and not yet received | 16 | Do not send |
| C15 | Announced transactions remembered but not yet requested | 1,000 | Forget the last ones of the oldest message, and ignore what is too much in one message |
| C16 | Signatures verified for unconfirmed transactions from this peer | 64 burst, then 8 per second | Keep the transaction waiting, and request no more from this peer until it is checked |
| C17 | IDs remembered as known to this peer | 2,048 | Forget the oldest |
| C18 | Requests from this peer waiting for an answer | 40 | Stop reading until one is answered |
| C19 | Answer bytes waiting to be sent | 256 KiB. Large answers are read from disk in parts | Stop producing until the peer reads |
| C20 | Deferred future headers from this peer | 32 | Evict that peer's latest timestamp |
| C21 | Bytes of `tx` answers that did not enter the mempool | 4 MiB burst, then 64 KiB per second | Request no transactions from this peer until the budget refills |
| C22 | Header syncs with this peer that failed (section 7.1) | 1 per 10 min | Send it no `getheaders` until then |
| C23 | Answer bytes sent to this peer | 32 MiB burst, then 2 MiB per second | Wait before sending more |
| C24 | The node's own messages that wait to be sent: requests, announcements, pushes | 256 KiB, each frame counted with 64 bytes on top | Do not send |

C6 and C7 do not count a `block`, `blocktxn`, `cmpctblock`, `headers` or `tx` that answers a request, or a push that the node uses. C10 to C14, C21, C22 and G5 bound those. In C21 a requested transaction counts as 262,144 bytes until it arrives, and an orphan counts until it enters the mempool. A charge made after reading may take a budget below zero, and reading then stops until it is positive again. A frame that is neither an answer nor a push is also charged if it breaks a rule or does not arrive whole. Otherwise a peer could connect again and repeat it for nothing. In G23 only bytes that have arrived count, so holding requests open uses up nothing there. The burst of 64 in C16 lets the largest relayed transaction through.

C18 was 16 in earlier drafts. That stopped honest peers: a syncing peer that asks for 16 blocks one at a time, as C12 allows, reaches it, and the node then read its other messages only between two blocks. Two honest nodes that do this to each other could block each other: each stops reading until it has sent an answer, and neither can send. In a test with socket buffers of 32 KiB, no block arrived and both connections ended after 94 s. Larger buffers can hide this. An honest peer can have 33 requests open under C10, C12 and C14, and a `ping`, a `getaddr` and three `getblocktxn` on top.

C23 also acts on an honest peer that downloads from one node at more than 2 MiB per second. A sync from ten peers over a 100 Mbit/s line stays below that.

### 11.2 The whole node

| ID | What is limited | Limit | One past it |
| --- | --- | --- | --- |
| G1 | Inbound connections after their handshake | 112 | Evict as in section 10.1, else refuse |
| G2 | Outbound connections | 11: eight full, two block-only, one temporary | Do not open |
| G3 | Unfinished inbound handshakes, which do not count in G1. Outbound ones count only in G2 | 32 | Close one of them, as in section 11.3 |
| G4 | Memory for payloads up to 65,536 bytes | 8 MiB | Wait |
| G5 | Memory for larger payloads, and for decoding and handling frames of any size | 64 MiB: 42 MiB for payloads, 6 MiB more only for blocks at the tip, 16 MiB for decoding | Wait |
| G6 | Blocks requested and not yet received, all peers | 160, or 16 for each of ten outbound peers | Do not send |
| G7 | How far ahead of the last connected block bodies are fetched | 1,024 blocks | Do not send. Apply the stall rule of section 8 |
| G8 | Compact blocks being rebuilt | 16 blocks and 32 MiB | Drop the one with the least work, then the oldest |
| G9 | Peers asked for one block in the last 20 s and still silent | 3, of which at most 2 inbound | Do not send |
| G10 | Peers selected to push compact blocks | 3, of which at least 1 outbound | Do not select |
| G11 | Syncs in progress through section 7.1 | 2, of which at most 1 with an inbound peer | Replace one, as in section 7.1 |
| G12 | Deferred future headers | 1,024 | Evict the latest timestamp |
| G13 | How far ahead a deferred header may be | 7,200 s | Drop |
| G14 | Invalid block IDs remembered | 4,096 | Forget the oldest |
| G15 | Transactions waiting for checks | 16 MiB, of which 8 MiB only for outbound peers. Each counts 1,024 bytes on top. A peer with 1 MiB waiting is asked for nothing more | Drop the last to arrive from the address, or outbound peer, with the most |
| G16 | Signatures verified for unconfirmed transactions | 64 burst, then 64 per second, for inbound peers. The same again for outbound peers | Keep the transaction waiting |
| G17 | Orphan transactions | 100 entries, 4 MiB, 5 min each | Drop the oldest from the address, or outbound peer, with the most: the most entries if there are too many, and otherwise the most bytes. If several have as many, the oldest of theirs. If the oldest of all went, one peer could push out everyone's |
| G18 | Rejected `wtxid`s remembered, for one hour or until blocks leave the active chain | 16,384 | Forget the oldest |
| G19 | Mempool | 256 MiB | Evict the lowest fee rate ([mempool](./mempool.md#5-when-it-is-full)) |
| G20 | Address table | 81,920 entries and 16 MiB | Replace within the same slot, or drop the new one if the old one is still good (section 10.1) |
| G21 | Stored headers that are on neither the best chain nor a sync in progress | 100,000 | Forget the branch with the least work |
| G22 | All memory for peers, without the mempool and the header index | 384 MiB | Refuse new connections, then evict inbound peers |
| G23 | Bytes of `tx` answers from inbound peers that did not enter the mempool | 16 MiB burst, then 256 KiB per second | Until the budget refills, request transactions only from outbound peers and from inbound address groups that used less than 1 MiB in the last hour |
| G24 | Header syncs with inbound peers that failed | 6 per hour, of which at most 2 with one address group | Until then, no header sync with that group, or with any inbound peer once all 6 are used |
| G25 | Answer bytes sent to inbound peers. Not counted: a block among the last 10, once per address, and a transaction announced on that connection, once, unless it was announced only because of its child or again with all that waits | 256 GiB per 24 h. For one address group, 32 GiB once all groups together have used 128 GiB, and 1 GiB once they have used 256 GiB | That group gets `notfound` for blocks that count, and is disconnected if it asks for anything else that counts |
| G26 | Recent blocks kept in memory for compact relay | 10 blocks and 40 MiB | Drop the oldest, and answer `getblocktxn` for it with `notfound` |
| G27 | Addresses remembered as passed on, for 20 h | 100,000, of which at most 1,000 in one address group | Forget the oldest, first within a group that is over its share |
| G28 | Block bodies on disk that wait for their parent | 1,023 blocks and 2 GiB, and the one that the store checks. They use no memory | Do not request more. G7 already implies it |
| G29 | Addresses remembered after they disconnect, for 1 h, with their budgets and what section 11.3 counts | 20,000 | Forget the oldest from the address group with the most |
| G30 | Addresses remembered from one outbound peer as a source (section 10) | 1,000 | Forget the oldest |
| G31 | Inbound connections in any state, closing ones included | 176 | Refuse |

The parts of G5 keep peers from blocking each other. A slow peer can hold memory for a payload, for as long as C3 allows, but memory for decoding is held only while the node itself works. If both came from one place, slow payloads could fill it and nothing could be decoded any more. G4 can never be full: each of the 123 connections holds at most one frame, and an unfinished handshake at most 1,024 bytes `[computed]`. Requests are served in the order they came, so small frames cannot keep a full block waiting.

A new inbound peer needs a place in G1 only once its handshake is complete, so an unfinished connection never pushes out a peer. A connection that has lost its place still holds a socket until the node has stopped working for it, for example reading a block from disk. G31 bounds those too. The node MUST also stop reading data for a peer that has gone. Without both, a few addresses that connect, ask for a block and leave used up all file handles of a test node.

**Implemented:** all rows of the tables but G22, in [`crates/node/src/p2p`](../crates/node/src/p2p/mod.rs). G22 is not checked yet, because most of what it adds up does not exist.

G22 leaves room for the other memory rows at the same time. G4, G5, G8, G15, G17, G20 and G26 add up to 180 MiB. C19 takes 31 MiB for 123 peers, C18 at most 39 MiB, if every request is a `getblocktxn` of full length, and C24 31 MiB. In our node G27 takes at most 22 MiB, G29 less than 15 MiB, and C15 and C17 with all that belongs to them less than 66 MiB (`crates/node/tests/p2p_memory.rs`). Together that is 384 MiB, before container overhead `[computed]`. G22 was 320 MiB in earlier drafts, which left out C18, C24 and G29. The header index stays outside of G22: its cache of 32 MiB is there without peers too, and to evict peers would not make it smaller. The list that G21 makes for a moment comes on top (section 7.3).

G25 does not count the first copy of a recent block, because new blocks have to spread. Every further copy counts. To tell them apart, a node remembers up to 20,000 pairs of recent block and address, and counts everything once that table is full. An address group is a /16 for IPv4 and a /32 for IPv6, as in section 10.1. The value of G25, about 3 MiB per second on average, is the operator's to change.

The share in G25 has two sides:

- **Hostile group:** it can use at most half of the 256 GiB, and that costs it all further answers that count. Other groups are still served.
- **Honest use:** the headers of a 10-year chain, fetched in both passes, take 757 MB `[computed]`, so even above 256 GiB a new node can sync headers and ask for addresses. Below 128 GiB there is no share, so a lone new node with ten peers and a 100 Mbit/s line is never refused.

So 256 GiB is not a hard total: each further group can add up to 1 GiB. C23 bounds the speed. A node keeps these counts for up to 20,000 groups and then forgets the group that used the least.

G16 is well above need: a full block confirms at most 264 inputs every 120 s, or 2.2 per second. Checking blocks always has priority over checking unconfirmed transactions, and G16 never applies to blocks.

Bodies for blocks are stored on disk only for chains with more work than the best one (section 8). For a node that has synced, filling the disk therefore costs real proof of work. A new node with a threshold of 0 lacks that protection until it knows the real chain (OPEN-3), which is why it asks all outbound peers for headers first.

**Bans.** Version 1 has no permanent ban and no points system. A node MAY avoid the address of a peer that it disconnected for a broken rule for 24 h, in a table of at most 4,096 entries. Addresses are shared by many users and easy to change, so this only saves work and is not a defence.

### 11.3 Who goes when many come at once

A handshake takes one round trip after the connection is open. The first questions of a new node, or of a check for hidden blocks (section 10.1), arrive with the end of the handshake, and each further one takes another round trip. All that is over in less than a second for most nodes, and a flood of connections must not use up all places in that time. So one rule decides who loses a place for a handshake (G3), or a place for a peer in its first minute (section 10.1). There are 32 of each.

**Rule.** If there is one newcomer more than places, the one with the highest *crowding* times *time* goes. That can be the one that has just come. Between equals, the last to come goes.

- *Time* is how many seconds ago the connection came, the current second included. The end of the handshake does not start it again.
- *Crowding* is fixed when the connection comes. It is the product of three numbers, each rounded to a whole one and at least 1:
  - the connections of its address, this one included. As in C6, an address is one IPv4 address or one IPv6 /64;
  - the addresses of its site, which is an IPv4 /24 or an IPv6 /48. One customer can usually get that much;
  - a hundredth of the sites of its address group, because many honest nodes are in the groups of a few large hosters.
- All three counts halve every 10 minutes. An address counts in its site only once, however often it comes: as 1 when it comes, and as a half 10 minutes after the last time. A site counts in its group in the same way.

So an address that comes every 16 minutes has a crowding of 1, if it is alone in its site and has fewer than 149 other sites in its group. In its first second it keeps its place against everyone who comes later. That is why a node waits for at least so long before it tries an address again (section 10.1).

**Why this way.**

- With crowding alone, someone who comes once from each of a few hundred addresses would beat everybody from a busy group, and could keep all places until C4 ends the handshakes.
- With time alone, everybody would lose the place as soon as a flood has filled the places once.
- If the first to come went between equals, 33 new addresses would push out any honest node. An attacker knows when to use them: they hold all places from one address, and one of those connections is closed when somebody else comes.
- If the time started again after the handshake, an attacker could fill the places for new peers while an honest node is still busy with its handshake.
- More places alone do not help. A node would need as many as an attacker opens in a second, and after the handshake each can take about 1 MiB.

Earlier drafts closed the oldest handshake of the largest group, and had 16 places. Then 100 silent connections per second from 20 groups kept out every node that was 200 ms away. If G1 was full, the newest peer went for each new one, so a single address with 5 handshakes per second was enough `[measured]` ([#604](https://github.com/post-quantum-reserve/core/issues/604)).

**What an attack costs.** An address that has rested for 16 minutes can close one place for one second. So 32 of them close a node for a second, and *n* of them for *n* / 30,720 of the time. The attacker chooses when. More than 20,000 always suffice if they are in about 190 address groups or more, because G29 remembers no more. In fewer groups, too many of them have a crowding of 2 `[computed]`.

In a model, the attacker has one address in each of many groups. They use whatever plan is worst for the honest nodes: a steady flood, waves, or waiting until an honest node comes, each with silent connections or with whole handshakes. Honest nodes are 300 ms away and need three round trips. This share of their visits works (`crates/node/tests/p2p_flood.rs`) `[estimate]`:

| Where the honest nodes are | 300 addresses | 1,000 | 2,000 | 5,000 | 10,000 | 15,000 | 30,000 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Each alone in its group | 100% | 98% | 96% | 83% | 69% | 52% | 0% |
| The same, but always the same 14 nodes, which come back after 16 to 32 minutes | 99% | 99% | 95% | 86% | 70% | 49% | 0% |
| In one group, 30 visits in 10 minutes | 100% | 98% | 94% | 86% | 72% | 56% | 0% |
| In one group, 100 visits in 10 minutes | 99% | 96% | 90% | 35% | 19% | 19% | 0% |
| In one group, where the attacker has a whole /24 | 100% | 98% | 95% | 85% | 68% | 54% | 0% |
| In one group, where the attacker has addresses in 100 sites | 100% | 98% | 96% | 83% | 68% | 54% | 0% |

So most rows are as good as the rule allows. The row with 100 visits is worse, because in the model each of the 128 sites of that group comes back every 13 minutes, which makes a crowding of 2. If each visit came from a new site, that would begin at about 105 visits in 10 minutes. With 5,000 addresses in only 20 groups, the attacker does no better: 73% to 96% of the visits work if these are in 250 sites of each group, and all if they are in one site of each.

With real sockets and 112 honest peers connected, an attacker with 40 addresses in as many groups opened 10,000 silent connections per second, or finished 3,000 handshakes per second. All 10 honest nodes that were 200 ms away got their answer. Another attacker waited for honest nodes and then finished 33 handshakes at once from new addresses, up to three times for each visit. 29 of 30 honest nodes got their answer. The last one came half a second after the attacker had used 33 addresses for another reason `[measured]`.

A flood of new addresses from one IPv6 /48 does not make the node forget the others, because G29 forgets those of the largest group first.

If everybody is honest, these limits do not act. In the hardest case of section 10.1, 17 nodes per second visit a full seed for 2 minutes, a tenth of them from one group, and all get their answer. With 16 places for new peers, 5% would not `[estimate]`.

**What it does not stop.**

- Someone with as many addresses as above, or with enough traffic to fill the line or the processor of the seed.
- Whoever stays for longer than a second can be pushed out at any time with 33 addresses that have rested, until its first minute as a peer is over. So during an attack a seed answers questions, but hardly anybody gets a lasting place there. That also hits a node that needs more than a second for its questions, because it is far away or a packet was lost.
- A node with a crowding of 2 or more can be pushed out in the same way in its first second. That is one whose address or site was used in the last 10 to 16 minutes, by somebody else or by itself. It can be behind a VPN exit, have an attacker in the same /24, or have just been restarted.
- A single address can take the places of 32 lasting peers of a full node, with 32 handshakes. After that, only peers that share their address group with others go, as section 10.1 says, and only for peers from many groups that stay for a minute.

## 12. How a new node joins

1. Take addresses from the seed list and the address table. Open outbound connections, at least three of them to seeds of different operators (sections 10 and 10.1).
2. Shake hands. Send `getaddr` to outbound peers.
3. Sync headers from one peer, and after 10 minutes from a second (section 7.1). Then ask every other outbound peer whether it has a chain with more work, and wait at most 60 s (section 8).
4. Download and fully validate blocks in height order from several peers.
5. Check the warnings of section 10.2.
6. Once at the tip, select up to three peers with `setrelay`, relay transactions, and accept inbound connections if reachable.

At step 4 the node checks everything itself. No step trusts a peer's height, service bits or clock.

## 13. Open choices

| ID | Choice | Working default | What would settle it |
| --- | --- | --- | --- |
| OPEN-1 | Encrypted transport for Mainnet (section 3) | Plain TCP, decided for the first testnet | A maintainer decision before Mainnet, after a review of permissively licensed code-based implementations |
| OPEN-2 | How long old versions are supported | Version 1 forever | A maintainer decision before Mainnet |
| OPEN-3 | `MIN_CHAIN_WORK` | 0 on test networks | A maintainer decision before Mainnet on who sets it and how it is checked |
| OPEN-4 | Short-ID function | SHA3-256 | A benchmark with a full mempool |
| OPEN-5 | Early sending of missing transactions | Coinbase only | #504, then a comparison |
| OPEN-6 | Largest relayed transaction | 262,144 bytes | A maintainer decision with OPEN-7 |
| OPEN-7 | Mempool policy | [Its own document](./mempool.md) | Testnet measurements, listed there |
| OPEN-8 | Set reconciliation | None | Measured testnet traffic |
| OPEN-9 | Transaction origin privacy | Random delays | A privacy comparison on a simulator |
| OPEN-10 | Tor and I2P addresses | Not supported | A maintainer decision |
| OPEN-11 | How first peers are authenticated on Mainnet (section 10) | No signing keys, decided for the first testnet | A maintainer decision before Mainnet: signed seed lists, or operators who promise to keep their addresses |
| OPEN-12 | Address groups by operator | /16 and /32 | Whether a map can be maintained without a trusted publisher |
| OPEN-13 | Limits in section 11 | As listed | Measurements in slice N4 |
| OPEN-14 | Messages for light clients: Merkle proofs, filters, history proofs | None. A light client can already sync headers | [#96](https://github.com/post-quantum-reserve/core/issues/96) and #72 |
| OPEN-15 | Serving old blocks without signatures | None. A node serves a block whole or not at all | A decision on pruning witnesses in #86 |

[RFC-006](https://github.com/post-quantum-reserve/core/pull/88) is an open draft on the node's internal design: storage, threads and dependencies. This file covers only what crosses the connection, and takes from that draft headers-first sync, address groups, compact blocks and the bounded deferral queue.

## 14. Example bytes

All use the wave 2 §8 fixture `G-0` as genesis, so `magic = 1ce1c356`. `[computed]`

`ping` with nonce `0x0807060504030201`:

```text
1ce1c356 0400 08000000 626e5967 0102030405060708
```

`ready`:

```text
1ce1c356 0300 00000000 50b79663
```

`hello` with versions 1 to 1, services `3`, nonce `0x1122334455667788`, height 0, flags `1` and agent `/pqr:0.1/`:

```text
1ce1c356 0100 47000000 6f440148
0100 0100 1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3
0300000000000000 8877665544332211 0000000000000000 01 09 2f7071723a302e312f
```

`getheaders` with request ID 1, a locator that holds only genesis, and no stop:

```text
1ce1c356 2000 45000000 432eca82
01000000 01 1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3
0000000000000000000000000000000000000000000000000000000000000000
```

Short ID for the `G-0` header, nonce 1 and the `G-0` coinbase `wtxid`: `60e585b45cd0`. A real compact block sends its coinbase in full. The example only fixes the byte order.
