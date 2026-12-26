# Miners on other computers

- **Status:** Draft and first working version (item T12 of the [testnet work list](./roadmap.md#testnet-work-list), [#95](https://github.com/continuon-org/core/issues/95)). For test networks only.
- **Scope:** the connection between a [pool](./mining-pool.md) and miners elsewhere. It changes neither how the pool counts and pays, nor any consensus rule.
- **Code:** [`remote.rs`](../crates/mining-pool/src/remote.rs) (the pool's side), [`proxy.rs`](../crates/mining-pool/src/proxy.rs) (the miner's side), [`wire.rs`](../crates/mining-pool/src/wire.rs) (messages), [`sign.rs`](../crates/mining-pool/src/sign.rs) (the pool's key).

A pool that only miners on the same computer can reach is of no use. But a pool that listens to the whole internet is open to anybody, and whatever lies between it and a miner can read and change what they send. This page says how both sides stay safe.

## 1. The design in short

```text
pqr-pool mine, audit ── this computer only ── pqr-pool connect ══ internet ══ pqr-pool run ── its node
        └── the miner's own node
```

- **The miner's side is a program of its own,** `pqr-pool connect`. It keeps one connection, checks everything that comes, and then looks like a pool on the miner's computer. `mine` and `audit` work with it without any change. All of the checks of [section 7 there](./mining-pool.md#7-checking-the-pool) still hold.
- **The pool has a name:** the digest of the first line of its log, which contains a public key. A miner gets it together with the address, for example from the pool's web page: `<name>@<host>:<port>`. Whoever gives a miner a false name can send it to another pool, as with any address.
- **The pool signs every job.** The header of a job fixes the payments, the transactions, and every earlier line of the log. So one signature covers all of it.
- **The line is not encrypted.** Section 5 says what a listener sees.
- **The pool's node and its simple interface stay closed to the outside.** Remote miners reach only the few messages of section 2.

## 2. Messages

Each message is a length of four bytes, lowest first, and as many bytes of JSON.

| From the miner | Answer |
| --- | --- |
| `hello`: version, and the name of the log it wants | `welcome`: network and first line of the log. The connection ends if the name is another one |
| `payee`: somebody who is paid for work from here | None. Jobs come by themselves |
| `share`: job, payee, nonce, and an `id` | The number of shares so far, or the reason of a refusal, with the same `id` |
| `transaction`: a part of a transaction of a current job | Up to 64 KiB of it |
| `parent`: a part of the block before a current job | Up to 64 KiB of it |
| `log`: a position in the log | Up to 128 KiB of whole lines, and the length of the log. No lines at its end, or if the pool has sent too much lately |
| `ping` | The number of the latest job |

**Only jobs are signed.** All other answers can be changed on the way, so the miner's side takes none of them on trust: a signed job commits to every byte of the log before it, a block and its transactions have the digests in a header, and whether a share counts and which job a block was is read from the log.

The pool sends each new job to all of them: header, coinbase and its Merkle proof, the digests of the other transactions, and the signature. The miner's side fetches only the transactions that it does not have yet.

**The signature** is SLH-DSA-SHA2-128s, one of the schemes of the chain, over the SHA3-256 digest of a tag, the name of the log, the number of the job, and the header without its nonce. Signing takes about 0.36 s, because the code signs twice to notice an error of the computer, and checking takes 0.16 ms `[measured, one computer]`. A miner therefore learns of a new block this much later, which is 0.3% of two minutes `[computed]`. The fast variant signs in 8 ms, but its signature has 17,088 bytes instead of 7,856.

The key signs jobs and nothing else. **No coin belongs to it.** Whoever steals the file `pool-key` can make jobs that look like the pool's, but the miner's node still checks each block, and the log still shows each payment.

## 3. Attacks and what stops them

Each row has a test, in [`tests/remote.rs`](../crates/mining-pool/tests/remote.rs) unless another file is named.

**Somebody on the way** who can read, change, hold back and repeat every message:

| Attack | What stops it | Test |
| --- | --- | --- |
| Answer in place of the pool | The first line must have the digest that the miner knows | `another_pool_cannot_answer` |
| Change a job so that the thief is paid, or make one up | The signature | `nobody_on_the_way_can_change_a_job` |
| Change the transactions of a job, so that its block is worthless | The miner's side computes both Merkle roots of the header itself | `nobody_on_the_way_can_change_a_transaction` |
| Repeat an old job, so that the miner works in vain | A job must have a higher number than the last one. For the first job after a start, the miner's node knows the tip | `an_old_job_does_not_come_back` |
| Show the miner another log, to make the pool look dishonest or to hide its share | The log is read, kept and handed on only up to a signed job, because that job fixes each byte before it. The rest is forgotten when the connection ends or the pool has no more | `nobody_on_the_way_can_change_the_log`, `nobody_on_the_way_can_change_the_first_line` |
| Spoil a share and say that it counts, so that the pool seems to hide it | The miner's side looks for each accepted share in the log. If it is missing, the share is sent again. If that does not help, the message names both who can be at fault | `a_false_answer_about_a_share_shows` |
| Give a false number for the latest job, so that the log seems to lack the newest shares | The log must have all jobs and accepted shares of this miner, whatever the pool says | `a_false_answer_about_the_latest_job_does_no_harm` |
| Change the block before a job, or say that it was another job | The block must have the ID in the signed job, and both Merkle roots must fit. Which job it was is read from the log | `nobody_on_the_way_can_change_the_block_before_a_job` |
| Change a signature in a transaction, which leaves its ID as it is | The second Merkle root of the header | `nobody_on_the_way_can_change_a_signature` |
| Send commands to the miner's terminal inside a text | Only printable ASCII is shown, and at most 200 characters | `a_text_from_the_way_is_harmless` |
| Copy a share and send it as one's own | The payee is part of the hashed nonce. For another payee it is another hash, which is worth nothing | `a_stolen_share_pays_its_owner` |
| Send a share again to have it counted twice, or before its owner does | It counts once, for its owner, whoever sends it. The owner's own message then gets the same answer | the same |
| Break the connection between a share and its answer | The share is sent again after the next connection, and counts once. If the pool finds it too old by then, the log decides whether it counted | `a_share_survives_a_lost_connection`, `a_share_survives_a_long_break` |

**This is the difference to Stratum V1,** the protocol of most Bitcoin pools, in which the connection and not the work says who is paid. There, whoever controls the line gets the miner's work paid to themselves. That is [well described](https://petsymposium.org/popets/2017/popets-2017-0028.php) and [still happens](https://braiins.com/blog/bitcoin-hashrate-hijacking-unencrypted-stratum-v1).

**Somebody who connects to the pool:**

| Attack | What stops it | Test |
| --- | --- | --- |
| Many connections, to take all places | At most 16 from one address and 500 in all. If all are taken, one goes that has sent no counted share for an hour: the one that has been there longest, times how many came lately from the same place. A miner who works keeps its place, and finds one again after a broken connection | `a_flood_does_not_push_miners_out`, `a_miner_finds_its_place_again` in `remote.rs` |
| Silent connections from an address that a miner shares with others | If an address has 16 places, one of its own goes by the same rule | `a_shared_address_stays_open` in `remote.rs` |
| Connections that say nothing, or something else | 10 s for the first message, 150 s between two | `strangers_lose_their_places` |
| Messages that are too long, or come byte by byte | 1,024 bytes at most, refused by their length alone. 20 s for a whole message, whatever comes in between | `messages_have_a_limit`, `a_slow_transfer_ends` in `wire.rs` |
| Asking for much and reading nothing | Each connection has threads of its own. A message that is not taken in 20 s ends it | `a_deaf_connection_stops_nobody` |
| Asking for much and reading all | 10 MiB at once and 512 KiB a second for each connection. Each message counts as 1 KiB at least, also one without an answer. The next question is read only after that | `a_greedy_connection_waits_alone` |
| Having the log, blocks or transactions sent again and again over many connections | 64 MiB at once and 4 MiB a second for all together who have no counted share. New jobs, and those who work, are not part of this limit | `strangers_cannot_hide_the_log`, `strangers_share_one_budget` |
| Many wrong or repeated shares | Each costs one hash, and as much of the budget as 15 KiB. After 20 the connection ends. Late shares are not counted, because honest miners send them too | `a_stolen_share_pays_its_owner`, `a_greedy_connection_waits_alone` |
| Many payees | 16 for each connection, and 100,000 remembered on one tip | `strangers_lose_their_places`, `a_program_has_few_payees` |

**A dishonest pool** can do to remote miners what it can do to local ones ([sections 1 and 7](./mining-pool.md#1-what-the-operator-can-and-cannot-do)), and the same programs notice it. The signatures add one thing: a pool that shows two miners different logs has signed two jobs with one number, or two logs with one name. **Both signatures together prove it to everybody.** No program compares them yet. The miner's side also limits what the pool can send: a message has at most 1 MiB, a block has the size that consensus allows, and the log 1 GiB.

## 4. Limits

| Limit | Value | Why |
| --- | --- | --- |
| Places | 500 | Many systems allow a program 1,024 open files, and the pool needs some of them |
| Places for one address (IPv4) or network (IPv6 /64) | 16 | Several machines behind one connection of a household or a small farm. `connect` needs only one for all machines at one place |
| Time in which a counted share keeps a place | 1 hour | A miner chooses a level at which it sends a share every few minutes at most |
| Time in which a counted share keeps one place for the next connection from the same address | 1 hour, for 10,000 addresses | Otherwise a miner is a newcomer after each broken connection. The pool forgets this when it starts again |
| Without a job for | 60 s | Then the miner's side connects again. An honest pool makes one every five seconds |
| Waiting time after a failed connection | 1 s, doubled up to 15 s, and up to twice that by chance | So that not all come back at the same moment |

## 5. What stays possible

- **Whoever controls the line can cut it.** The miner then earns nothing until it finds another way, but loses nothing that it has. If they only delay messages, or answer that a share came too late, `mine` can report that the pool refused too many shares, although the pool is honest. If they hold back the newest jobs and also change the pool's word for the latest one, the log ends too early, and `audit` can miss a block in it. `mine` and `audit` therefore say with each problem that somebody on the way can be the cause, if the pool is on another computer.
- **A listener sees who is paid, how much work they do, and from which address.** The published log shows the first two anyway. The address is new. Encryption that lasts against quantum computers needs a key exchange with lattices, and the project does not use those in the node ([first testnet, OPEN-1](./p2p-wire.md)). Who wants to hide the address can use a VPN or Tor.
- **A large flood can still fill the pool's line** before it can refuse anything. Only the operator's network can stop that. Section 3 protects the places, not the bandwidth.
- **A new miner has little time in a flood.** It gets a place, but keeps it only until enough others have come:

  | Flood | A newcomer keeps its place for (median) |
  | --- | --- |
  | 250 connections a second, random addresses | 1 s |
  | 25 a second, random addresses | 15 s |
  | 250 a second from 10,000 fixed addresses | 40 s |
  | 250 a second from 1,000 fixed addresses | 407 s |

  `[simulated in the review of this page, with 100 places held by miners who work]` With real difficulty a first share takes minutes, so nobody new can join during a large flood of the first kind. After a new start of the pool, everybody is new. Those who have worked in the last hour stay, and come back after a broken connection. In a test with the real programs and the first kind of flood, a miner that was there before and one that came in the middle both worked on, because shares are easy on the local test network. The pool used 506 files and 21 MB of memory `[measured, one run of 45 seconds]`. Somebody with many addresses in many networks, and a little real work from each, can fill all places. They pay for it with that work, and are paid for it like all others.
- **Strangers can slow each other down.** If many ask for blocks and transactions without working, a new miner waits longer for its first job.
- **Traffic.** After each block a miner's side fetches the transactions of the first job, at most about 2 MB of them, and the log grows by about 35 MB a day with 100 payees `[estimate]`. A miner's own node already has most of these transactions; using them is left for later.
- **More than 500 connections** need a second pool, or a later version that does not use two threads for each.

## 6. Trying it

On the pool's computer, with a [node](./running-a-node.md) on port 19332:

```bash
target/release/pqr-pool run /tmp/pqr-pool 19333 19332 0.0.0.0:19335
```

It prints the pool's name and address. On the miner's computer, with a node of its own on the same network:

```bash
target/release/pqr-pool connect /tmp/pqr-far <name>@<host>:19335 19333
target/release/pqr-pool mine <address> 200
target/release/pqr-pool audit
```

**On the local test network, ask for at most 40 shares at a time.** A block takes about 15 hashes there, so the time for a signature is longer than the time for a block. The miners wait for most of the time, and `mine` then blames the pool: after 5 seconds and half of its run without a job on the tip, it stops. With two minutes between blocks, the wait is 0.3% of the time.

`mine` and `audit` need a few seconds longer than with a pool on the same computer. They wait for the next signed job, because only that one confirms the end of the log. `account` does not work this way: it is the pool's own word, and `audit` says the same with proof.
