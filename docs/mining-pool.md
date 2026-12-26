# A mining pool that holds nobody's coins

- **Status:** Draft and first working version for the local test network (item T12 of the [testnet work list](./roadmap.md#testnet-work-list), [#95](https://github.com/post-quantum-reserve/core/issues/95)). Pre-launch: no coin exists yet. **Not ready for the public testnet:** section 9 lists what is missing.
- **Scope:** how a pool counts work and pays for it. None of this is a consensus rule, and it needs no change to one. Anybody can run a pool with other rules.
- **Code:** [`crates/mining-pool`](../crates/mining-pool/src/lib.rs), program `pqr-pool`.

One miner alone waits long for a block. A pool shares the reward of each block among all who worked, so that each is paid little and often. Most pools receive the reward themselves and owe it to their miners. If such a pool is robbed, seized or dishonest, the coins are gone.

**Here every block pays its whole reward, fees included, to the miners directly, in its coinbase transaction.** The pool has no address, and its only key [signs jobs](./mining-pool-remote.md) and can move no coin. It never holds a coin, not even between two blocks.

## 1. What the operator can and cannot do

| The operator cannot | What prevents it |
| --- | --- |
| Hold, freeze or lose a miner's coins | No output belongs to the pool |
| Take part of a reward without being seen | The audit (section 7) compares every job with the published log, also those that won nothing. Each miner's program checks that the log has every job it worked on, and audits the same copy, so a job with other payments cannot be hidden from those who mine it |
| Mine for itself and have the same work paid by the pool | The log shows that the header of each job has the pool's payments. A block for it pays the miners, whoever finds it |
| Count one piece of work in several logs without being seen | Each block names the log that it pays for. If people are shown different logs with the same start, each finds the others' blocks in the chain |
| Invent work, or change it later | Each share in the log is a proof of work that anybody can check. Each block commits to every line of the log before it is mined. The programs remember the log that they saw, and say so if the pool shows another one later |
| Steal a miner's share | The miner's payout digest is part of the hashed nonce |

| The operator can | What a miner can do |
| --- | --- |
| Refuse or ignore a share | The miner's program says how many shares were refused as too late. It fails if its own node still had the same tip, if a refused share's block is in the chain, or if there were more than five and a fifth of all (section 7). The miner cannot prove to others that the shares were sent. Leave |
| Hold back a block that a miner found | **Not if the miner has a node.** Its program sends each block to this node itself (section 7) |
| Give out a job whose block no node takes | The miner's program has its own node check the whole block first, and does not work on it (section 7) |
| Mine for itself with real work, like everybody else, and write its own shares last on each block | They earn at most an eighth more if all of the pool's blocks are in the chain, and more if few are (section 7) |
| Choose the transactions of the blocks | See them (`getworkblock`), and leave. Section 9 names the remedy |
| Stop, or start another log | **Work that later blocks should have paid is then lost** (section 3), and so is unpaid credit (section 4) |
| Give each miner a log of its own | **No program shows this.** Compare the log with other miners (section 7) |

**Credit is a record, not a coin.** It says that later blocks should pay a miner more. Nobody holds coins for it, so nobody can be made to pay it. If the pool stops, or finds no more blocks, open credit is worth nothing. The pool therefore keeps credits small and publishes them.

## 2. Counting work

A **share** is a hash that is good enough to show work, but usually not good enough for a block. A miner chooses a **level** from 0 to 10: at level *n* a share is 2ⁿ times easier to find than a block, and counts for 2⁻ⁿ of one. A small miner takes a high level and sends more shares, each worth less. On average the worth is the same at every level.

The 32 bytes of the nonce are:

| Bytes | Content |
| --- | --- |
| 0 to 15 | The miner: the start of a SHA3-256 digest of its payout digest |
| 16 | The level |
| 17 to 23 | Free, for example one number for each machine |
| 24 to 31 | Counter |

Because the miner and the level are hashed, neither can be changed after the hash is known. Nobody can send another's share as its own, and nobody can find a lucky hash first and then claim that it was meant to be a hard one. All miners work on the same block, and the counter is where the [GPU kernel](../hardware/gpu/README.md) has it.

A share counts only for one of the 16 latest jobs, all on the current tip, and only once.

## 3. Sharing the reward

**A block pays for the latest work before it, up to eight blocks' worth.** Shares are counted back from the newest one until their worth adds up to 8, wherever a block was found in between. Each miner earns the part of the reward that its work is of this window. This is pay-per-last-N-shares, in the form that Rosenfeld calls [unit-PPLNS](https://bitcoil.co.il/pool_analysis.pdf).

- A share earns the same on average whenever it comes, so joining only at good moments ("hopping") gains nothing.
- A miner that leaves is still paid for the work in the window, as long as the pool goes on.
- **If the pool stops, or starts another log, the work in the window is not paid any more.** A full window would still have earned four blocks' rewards, for all miners together. This is far more than all credit. A new miner has most to lose, because the window is full of others' work when it comes. If it does all the work from then on, it has been paid a sixteenth of a reward after one block's worth of work, and four rewards after eight.
- The pool bears no risk. In bad luck everybody is paid less for the same work, in good luck more.
- There is no fee for the operator. One would be an ordinary output that every miner sees.

[OCEAN's TIDES](https://ocean.xyz/docs/tides) also uses a window of eight blocks' worth. There, amounts too small for an output [stay with the pool](https://ocean.xyz/docs/terms) until they are large enough. Here they do not.

Before the first share there is nobody to pay. The first job pays the first miner who asks.

## 4. Payments that do not fit

A block cannot pay everybody. The rules of the chain limit it:

| Rule | Effect |
| --- | --- |
| At most 1,024 outputs in a transaction | At most 1,024 miners in a block |
| An output weighs 512, a block at most 2,097,152 | 100 payees take 2.4% of a block, 1,000 take 24%. The space is lost for fees |
| An output costs a signature to spend, 7,930 atoms at the lowest rate ([waiting transactions](./mempool.md#2-what-a-node-keeps)) | Very small payments are worth nothing |
| A coinbase can be spent after 720 blocks, a day | Payments come at once but wait a day |
| No output can be shared by several owners under conditions | One output cannot pay a group that splits it later |

So some miners must wait. Since the pool may not keep their part, the block pays it to other miners, in advance:

- a miner who has earned more than it was paid has a **credit**;
- a miner who was paid more than it has earned has an **advance**.

Later blocks pay credits with a larger output, and pay less to those with an advance. **All balances together are always 0.** Total credit is exactly the sum of all advances.

**The weakness is an advance to a miner who then leaves.** It keeps the coins, and somebody else's credit is never paid. So an advance is at most a quarter of what the miner's work that is still in the window can be expected to earn. That work already exists. If the miner leaves, later blocks deduct the advance from what this work earns, as long as the pool keeps finding blocks at the usual rate.

That limits what a pool can carry. If the advances do not take up what the waiting miners earned, the block pays more miners, up to the limit of 1,000 instead of the usual 100. Only when 1,000 are not enough do advances exceed their limit. With miners of equal size, 3,000 fitted (up to 919 were paid by one block) and 3,500 did not `[simulated, one run each]`. A block paid 322 of 1,000 miners on average. More miners fit if some are much larger than others. **A larger group should be several pools,** which is also better for the chain.

## 5. Who is paid

1. Everybody's claim is its balance plus its part of this reward. All claims add up to the reward.
2. Claims of at least 100,000 atoms (0.001 PQR) get outputs. Three of four places go to the largest claims, and every fourth to the one that has waited longest. A miner who has left with a small credit is therefore paid too.
3. If the chosen claims are less than the reward, the rest is given as advances, in proportion to what each may get. If they are more, each is paid a little less and keeps the difference as credit.
4. Smaller claims are paid only if too few others are there.

Everything is computed in whole atoms and in a fixed order, so everybody who has the log gets the same outputs. With 300 miners and 20 usual places, total credit was about two fifths of one block's reward after 500 blocks `[simulated, one run: crates/mining-pool/tests/book.rs]`.

These numbers are choices, not measurements from a live pool: a window of 8, 100 and 1,000 payees, 100,000 atoms, level 10, and a quarter for advances. The testnet should test them.

## 6. The log

The pool writes these lines to `pool-log.jsonl` and publishes the file:

| Line | Content |
| --- | --- |
| `pool` | Only the first line: the genesis ID, the rules and 16 random bytes. A pool does not open a log of another chain or with other rules |
| `miner` | The payout digest of a new miner |
| `job` | A header to mine, how many shares it pays for, what it pays, and the proof that the header has these payments |
| `share` | Job, miner and the rest of the nonce. If it is good enough, it is a block as well |
| `block` | A solved job that no share shows (see below) |

Five rules keep the log honest, and a log that breaks one does not replay:

- **A job commits to every line before it,** of every kind, in their order. Once a miner works on a job, nothing before it can be added, moved, changed or left out. An earlier version committed only to the shares. An operator could then keep lines free at the start of the log, where no share counts yet, and later write jobs for new blocks there that paid the operator alone. In a test with three miners at once, an operator that did no work got 29% to 33% of the coins this way, and 52% to 59% with six `[measured, three and two runs]`.
- **A job counts every share before it, no more and no fewer.** A pool could otherwise leave out the newest work and go on paying for old work. If shares arrive while a job is made, the pool splits the reward again.
- **No two jobs have the same header.** Otherwise one proof of work would count twice. If nothing is new in the same second, the running pool makes no new job.
- **A share is for a job on the same block as the newest job, with no job on another block in between.** A pool could otherwise accept shares and keep them back, give out jobs on the next blocks that do not count them, and write them down up to 15 blocks later, after one more job on the old block. In a test, an operator that did no work got all of the first 12 blocks this way.
- **The header of a job has a coinbase with exactly these payments.** Only so is the work for it work for the pool. An operator could otherwise mine for itself, keep the blocks, and write down the hashes that found none.

The pool keeps nothing else. After a restart it reads the log again and repeats every check. A half-written last line is cut off. The log is on the disk before a job that pays for it goes out.

All lines form a hash chain. The digest after each line is a SHA3-256 hash of the digest before it (32 zero bytes at the start) and of the line as the pool writes it, without the end of the line. The digest after the last line before the job stands in the `miner_tag` of the coinbase, so **each block fixes the work it pays for before it is found**. The digest of the first line stands there too, as the name of the log.

**Blocks that leave the chain** paid nobody. The balances are always computed from the pool's blocks in the active chain, so they are undone, and return if the block does. While it runs, the pool looks back to 100 blocks below its last job, also if it stood still for longer. When it starts, it looks at all of them.

**A miner sends a solved block to its own node, and not only to the pool.** The block pays everybody either way. The pool finds it in the chain and records it, also if the block joins the chain late, up to 100 blocks deep. Otherwise the same credit would be paid twice. If the block arrives before the share, the pool counts it as this share, as long as there is no newer job and it knows the miner. It then accepts the share too, but does not count it twice.

## 7. Checking the pool

### What the checks must guarantee

If `mine` succeeds for a miner, and the audit of the same log finds no fault, then:

1. **Every coin that a block of this log pays is for work in the log, by the rules of sections 3 to 5.** The only exception is a block from before the first share, which pays the log's first miner.
2. **All work in the log is a proof of work for one of its jobs.** The operator's own work is held to the same proof, and counts the same.
3. **Every share of this miner that the pool accepted is in the log.** It counts for each job written after it, and it is written before the first job on another block that follows its own job.
4. **Nothing in the log depends on what came later.** Each job fixes all lines before it.

Each kind of line, and each way in which a block pays, is held to this as follows:

| Line | What the operator could do with it | What prevents it |
| --- | --- | --- |
| `pool` | Name other rules or another chain | It is hashed into every job. The audit prints the rules |
| `miner` | Come first in the log, and be paid for a block before the first share | Nothing. This is one block for each log |
| `job` | Pay somebody else, count less work, claim an easy difficulty or a wrong height, or stand at a better place | The header proves the payments, the audit computes them again, and the job fixes all lines before it. For a job on a block that is not in the chain, the audit cannot compute them, but its block is not in the chain either |
| `share` | Be invented, count twice, or stand somewhere else | Proof of work, and the jobs after it. **Its place among the shares since the last job is the operator's choice** (see below) |
| `block` | Be left out | The audit looks for the blocks of all jobs in the chain. One that is not in the chain changes nothing |

| Payment | Backed by |
| --- | --- |
| A part of the reward | Shares in the window |
| A credit that is paid | Shares in an earlier window, less what earlier blocks in the chain paid |
| An advance | Shares that are still in the window. It is deducted later |
| The whole reward, before the first share | Nothing |

**The miner's program must also guarantee something that no log can show:**

5. **Every block that this miner solves reaches a node that the operator does not control.**
6. **The miner works only on blocks that its own node would take next.** So its work is not lost, whatever the pool says. Between two blocks at the same height, on the same block, the pool can choose. If the node's tip is a block of the pool, the miner leaves it only for another one that the pool names as its own, and afterwards the program looks for that one in the log.
7. **In each run, the pool can refuse at most five shares and a fifth of all as too late,** and answer with jobs that are not on the tip for at most 5 seconds and half of the time. Then the program stops. A slow answer with a good job is not limited (see below).

An earlier version had only the audit. An operator that kept the miners' blocks out of the chain, and worked for itself outside the pool, then got all coins with a quarter of the work, and no audit can close that. These three do, for miners with a node of their own.

**The checks cannot say what is not in the log.** The operator can refuse work, choose the order within one block, and show others another log. The rest of this section gives the size of each.

**Dishonest operators at random.** The test [`cheat.rs`](../crates/mining-pool/tests/cheat.rs) lets operators mix eleven tricks at random, against the real `mine` and `audit`: refuse work, answer late, keep blocks or shares back, hide that a block was found, give out jobs below the tip, and write jobs at any earlier place of the log. Four more are tried alone: jobs that are too hard, answers that wait for the next block, the same only as often as the miner's program allows, and honest work alone before the first miner comes. No operator without work got more than the first block unless a program reported a fault. With the older digest, which covered only the shares, and without the check for blocks of refused shares, the same test finds the trick with the free lines.

The same test measures operators that also work. Three miners did up to 300 shares each at once, and the operator about a quarter of all work. All numbers are for the local network `[measured, eight runs each]`:

| The operator | Its work | Its part of the work that was not refused | Its coins | A program reports a fault |
| --- | --- | --- | --- | --- |
| does nothing wrong | 28% | 30% | 29% | no |
| writes its own shares last | 27% | 29% | 30% | no |
| writes jobs into free lines at the start of the log | 27% | 29% | 29% | no, but the log cannot take these jobs |
| refuses as many shares as the miner's program allows | 25% | 30% | 29% | no |
| answers up to 30 milliseconds late, to refuse more shares | 26% | 30% | 30% | in 7 of 8 runs |
| does both: answers late, and writes its own shares last | 26% | 29% | 31% | in 6 of 8 runs |
| sends no block of the miners, and works outside the pool | 27% | 29% | 28% | no |
| does the same after it mined 500 blocks alone in its pool | 27% | 29% | 30% | no |
| refuses the shares that solve a block, sends no block of them, and works outside the pool | 27% | 31% | 30% | always |
| gives out some jobs below the tip (a fifth), and works outside the pool | the miners stop after about 12 blocks | | | always |
| gives out only jobs below the tip, and works outside the pool | the miners stop after 10 seconds, without any work | | | always |
| gives out a job that is 65,536 times harder now and then (5%), and works outside the pool | the miners stop at the first one | | | always |
| answers each share only when there is a newer block, and works in the meantime | the miners stop after about 7 shares each | | | always |
| refuses the shares that solve a block, and sends the blocks | 27% | 30% | 31% | always |
| writes accepted shares down after the next job | 28% | 30% | 75% | always |

Before the miners sent their blocks themselves and had their node check each job, the operator got 92% to 100% of the coins if it kept their blocks back, gave out only jobs below the tip, or now and then one that was too hard. No program noticed it.

Of 160 random mixes, 25 were not noticed. The best of them got 8 percentage points more of the coins than its part of the work. An operator among them that did nothing wrong got 4 more, so much of this is chance `[measured, one run each, about 50 blocks]`.

### How they work

**A miner's program checks each job before working on it.** The coinbase must be in the block, have the pool's form and pay at least the whole subsidy. Then the program fetches the whole block (`getworkblock`), compares it with the job, and has the miner's own node check it (`checktemplate`). The node checks everything except the proof of work: that the block is on its tip, and the difficulty, the transactions and the reward. The time must not be more than a minute ahead of this node. If the job is on another block than the tip, the program asks again. If something else is wrong, it stops.

**Two blocks at the same height.** The pool and a miner can use different nodes, and each node keeps the block that it saw first. Neither passes the other one on, because it has no more work. If all miners of the network were in the pool, they would wait for ever for somebody to end the tie. So there are two rules, both only for blocks with exactly the same work:

- The pool works on its own block, also if its node saw somebody else's first. Of two own blocks it keeps the first one.
- If a job is on another block than the tip of the miner's node, at the same height, the program fetches that block from the pool (`getparentblock`). If it follows the same block as the tip, the program gives it to its own node, which checks it in full and then prefers it. The miner goes on with the job.

The miner's node stores each such block for good. Two blocks on the same one have the same difficulty, so each costs the pool as much work as a real block. Without this condition, a pool filled the disk of a miner's node with 164 MB of nearly worthless blocks in 14.5 seconds `[measured in the review of the first version]`.

**The program does not leave a block of its pool for one of somebody else.** An operator who also mines alone could otherwise have the miners work against their own blocks. If the pool says that the other block is its own too, it has to name the job. The program looks for that job in the log afterwards, like for those that it worked on itself. A pool that claims a foreign block is found out this way.

The program tells by the tag whether its own node's block is the pool's. It compares the tag with the log that its first job named, and stops if a later job names another log. The rule has three limits:

- It protects only a block that was the tip of the miner's node. If this node had the other block first, the miner works on that one, also if the pool's block is the miner's own.
- Anybody can copy the tag into a block. If such a block is tied with another one of somebody else, miners whose nodes have the copy wait for the next block. `mine` counts this as time without a job on the tip and can blame an honest pool for it (section 9).
- If two chains are tied over more than one block, the miner does not change. It waits until one of them is longer.

Between two blocks of others, the miner takes the pool's choice. An operator who mines alone and keeps a block back until somebody else finds one can use this: all miners of the pool then work on the operator's block. This costs the miners nothing, because both blocks pay them nothing, but it hurts the miner of the other block. In other pools the operator has this power too.

In tests with real programs, the pool and its miners used nodes of their own. With all miners in the pool, 24 of 325 solved blocks were lost and nobody stopped. With somebody else finding about two blocks in five, 25 to 32 of about 380 were lost, and no program blamed the pool `[measured, four runs]`. An earlier version stopped at the first tie.

Which of two equal chains a node follows is not part of consensus, so no rule of the chain changes. After a restart, a node goes back to the block that it stored first. A miner's node changes again with the next job. The pool has its own node take the pool's block again before it makes the next job, once for each block, unless the pool itself has started again too. Two pools that share a node would otherwise take it from each other in a tie.

**When a share solves the block, the program sends the block to its own node at the same moment as the share goes to the pool.** It does not wait for the pool's answer.

The test miner does not check that the miner itself is paid, or how much. That needs the log and a node, and only the audit does it, afterwards. After mining, the program looks for its own jobs and shares in the published log, and complains if one is missing. Only the miner can do this, because nobody else knows them. It then audits the same copy of the log with its own node. This matters: a pool could show the miner a log with its shares, and everybody else one without. The shares then contradict the jobs after them.

**A pool could also show another log the next time,** one that goes on from before the miner came. Such a log has no fault. So `mine` and `audit` remember how many lines the log had, and the digest after them, in the file `pool-seen-<port>.json`. A later log must have the same digest at that place. This also covers the last few shares, which no job counts yet. Two people who audit the same pool can compare the digests that they are shown. Programs in the same directory copy and check the log one after the other. At the first run nobody remembers anything, so a new miner can still be given a log of its own (see below).

**`pqr-pool audit` replays the whole log against a node that the auditor trusts.** It reports:

- a log without its first line, also an empty one;
- shares without real work, or counted twice;
- jobs that have a share, and a difficulty that is not the chain's; jobs with a wrong height, or for a block more than 100 below an earlier job, where work can be much easier;
- pool blocks that are in the chain but not in the log;
- jobs that pay anything else than the log says. A block is always for a job, so this covers what was paid;
- blocks in the chain that name this log but are not in it. The pool hides them, or shows other people another log with the same start, or somebody copied its tag, which anybody can do. The audit warns of them without calling them a fault, and the miner who found the block can tell which it is.

The last point matters most to a small miner. An operator can work in its own pool for a while, and then give each miner a separate copy that goes on from there. The operator's old work counts in every copy until the miner alone has done eight blocks' worth of work, and each copy replays without a fault. In a test with 20 such miners, they did all the work after the copying and got 10% of the coins, instead of 88% in one log `[measured, 8 runs]`. Only the blocks of the other copies in the chain show this, once there are any.

It cannot see shares that the pool never wrote down. It does not know the exact difficulty of jobs on blocks that have left the chain, or that never existed. It says how many shares these are, and reports a job there whose work is more than an eighth easier than the chain's. It cannot check either how such a job divides the reward. A pool can show a log that ends too early, so the audit says for which block the last job is. It cannot tell when the first jobs of a log were made: an operator can start a log with easy work on old blocks, which counts until eight blocks' worth of newer work has replaced it. It uses the rules that the pool names, and prints them. Nothing compares them with those of section 5. With a window of 64 blocks' worth, the longest that is allowed, old work counts eight times as long. It checks that a block pays the whole subsidy, and that all it pays goes to the right miners. It does not check that the coinbase claims all fees. A pool that leaves out fees burns them and gains nothing.

**Nothing shows that a log was made for one miner, also on the local test network.** An operator can open a new pool and work in it alone. The blocks that it finds pay it for this work in full. After eight blocks' worth it gives the pool to one new miner, and opens the next one. The miner's blocks then pay for the operator's work once more, until the miner alone has done eight blocks' worth. Each of these logs has a name of its own and no fault. In a test, 20 miners did 1.6 blocks' worth of work each. In one shared pool they got 32.5 rewards for it, and 1.4 with a pool for each. The operator got 209 rewards for 160 blocks' worth of work `[measured, one run each, unchanged code]`. It does not even need to work: before the first share there is nobody to pay, so the first job of a log pays whoever asked first, and its block can pay the operator alone. It can stretch this over more blocks: it refuses each share that solves a block as too late, after the next block is there, and sends the block itself. The log then has blocks and no shares, and every block pays the operator. `mine` fails if it finds the block of a refused share in the chain, but only at the end of its run, and only for its own shares. The only remedy today is that miners compare: `audit` in a directory with the file `pool-seen-<port>.json` of another miner fails if the pool shows another log than that miner saw.

**A pool cannot hold back blocks that miners find, if the miners have a node.** Without one, nobody else learns of a block that the pool does not send. The operator gains from that if it also mines for itself outside the pool: with a quarter of the work, it then got all coins in a test with an earlier version. It can hide it too. It waits with its answer to a share that solves a block until there is a newer block, and says that the share came too late. So the audit also says how many blocks the shares are worth, next to those that were found and those in the chain. By chance alone, much work practically never finds no block (section 8). But an operator can mine alone and honestly in its own pool first, which is paid in full, and hide later blocks behind these. **So a miner without a node has to trust the operator to pass its blocks on, and to give it good jobs:** those that are too hard or below the tip are only noticed with a node. `pqr-pool mine` always needs one.

**A pool can refuse shares that came in time.** The operator can hold back its answer until there is a newer block, and then say that the share came too late. The miner loses the pay for this share, but not its blocks. So the program counts these refusals, and stops at more than five and a fifth of all shares. In a test in which the operator refused every share like this, it stopped after about seven for each miner. An operator that refuses exactly as many as the program allows is not noticed. In a test it did 25% of the work and got 29% of the coins with 300 shares for each miner. With 50 shares, of which the five free ones are a larger part, it did 31% and got 39% `[measured, eight and six runs]`. With a quarter of the work, a fifth of refusals makes it 29% of the counted work `[computed]`.

**The five free refusals start again with each run of `mine`,** so many short runs protect a miner badly. With 10 shares for each miner, an operator had 18 of 30 refused without being noticed, and got 86% of the coins for 61% of the work `[measured, six runs]`. A miner should let the program run for minutes, not for a number of shares (see below).

**A pool can also give out old jobs for a while after each block.** The miners lose this time, and the operator's own work then counts for more. The program allows it for half of the time. With a quarter of the hash rate, an operator that uses all of this does 40% of the counted work in a long run, and 45% if it also refuses a fifth of the shares. The first five seconds are free in each run, so short runs protect badly here too: it is 44% in a run of one minute, and 86% if a run with half a second of work is stretched to eight seconds `[computed]`. It is still paid only for real work. In a test, `mine` found no fault in a pool that did this for 47% of the time, and took 40 seconds for 6,000 shares instead of 21 `[measured, one run each]`. In the table above, the operator that gives out a fifth of its jobs below the tip is noticed only because it writes them into its log: its other jobs end with that, and it has to refuse their shares.

The limit is a fifth, because on the local network blocks come many times a second and some shares are really late. The real pool refused none of 72,000 shares of up to three honest miners at once, but the slower one in the test refused about one in ten `[measured]`. An earlier version measured the time of the answers instead. It blamed honest pools in long runs, and missed dishonest ones in short runs.

**A pool can answer slowly.** The test miner waits for each answer, so a slow pool wastes its time, also if it accepts the share or gives out a good job. This is not called a fault, and nothing limits it: a real miner goes on working while an answer is on its way. `mine` prints how long it has waited for the pool in all, for jobs and for answers to shares.

**The pool chooses the order of the shares on one block.** Nothing shows when a share came. So the operator can keep its own shares back until a block is found, and write them down after all others. Each is then paid by one block more than others, and else by the same number. That number is on average eight if all of the pool's blocks reach the chain, so **the gain is at most an eighth.** If only a part *f* of its blocks reaches the chain, it is 8*f*, and the gain is at most 1/(8*f*) `[computed]`. In a test with all blocks in the chain, the operator did 10.0% of the work and got 11.1% of the coins, and 35.9% for 33.3% `[measured, 800 blocks, one run each]`. With three miners at once on the local network, about one block in six was in the chain in an earlier version. The operator then got 17% of the coins for 11.1% of the work, and 12% without this order `[measured, 4,500 shares, three runs each, before the miners sent their blocks themselves]`. When it also kept each block back, it got far more, because fewer blocks reached the chain. It cannot do this any more. `mine` and the audit report no fault. No audit can close this, because the operator can always say that the share came last.

## 8. Miners who hide blocks

A miner can send all its shares and throw away those that are blocks. It loses its own part of these blocks, and the pool loses all of it. **No pool can prevent this on this chain:** a miner must know the target of the block to earn its reward, so it can tell when it has one. A rule that hides this from miners would have to be part of consensus, and none is proposed here.

What a pool can do is count. Work worth *U* blocks finds no block with a probability of about e⁻ᵁ: 5% for 3 blocks' worth, 0.7% for 5. The log contains all that is needed, so anybody can count. It proves nothing about a single small miner, and an attacker can use many addresses. The version here does not refuse anybody for it.

## 9. What this version leaves out

**Before the public testnet:**

- **Connections from outside** are a first version with a [page of its own](./mining-pool-remote.md). They have not been used over the internet yet, and they are not encrypted.
- **Honest refusals.** `mine` calls it a fault if the pool refuses a share as too late while the miner's own node still has the same tip, or if the block of a refused share is in the chain later. With a node of its own for each, a block reaches one of them first now and then, and one of two blocks at the same height can win late. A few such refusals must be allowed, and a block that the miner's node has and the pool's node does not have yet is no fault of the audit. The two limits for late shares and for jobs behind the tip are for the local network. With a block every two minutes, both can be much lower. A share for a job that is more than 16 jobs old is refused as well, although the tip is the same. That takes about 80 seconds, which the test miner never needs.
- **A tie that a miner waits out.** If a miner's node has a block of the pool and the pool's node has somebody else's at the same height, this miner has no work until the next block (section 7). That happens when the pool gets the other block first and then refuses the share for its own as too late. The same happens if somebody copies the pool's tag into a block that is then tied, or if a tie is longer than one block. It is rare with two minutes between blocks, but `mine` counts the time as time without a job on the tip.
- **One log for all miners.** A miner cannot tell whether others are shown the same log (section 7). The latest digests must stand where all miners see the same, for example with several people who audit the pool.
- **The cost of the miner's check.** Its node checks each new job in full, twice: once to learn the time, and once for the job. With a full block this has not been measured. A miner that has seen the transactions before need not check their signatures again.
- **Miners without a node** must trust the operator to pass their blocks on and to give out good jobs (section 7). They could send their blocks to several public nodes, and ask these for the tip and the difficulty.
- **The GPU miner.** `pqr-pool mine` is a small test miner that gives up after 100,000 hashes.
- **Work for its own transactions.** Miners cannot choose the transactions. A remedy is a job that a miner proposes and the pool only checks for its coinbase, as in Stratum V2's job declaration.
- **Work measured in hashes.** A share counts as a part of a block at the difficulty of its own job. It must count by its hashes, compared with the difficulty of the block that pays for it. Otherwise an operator can start logs with easy work on old blocks (section 7).
- **Slow answers.** `mine` and `audit` stop at a log of 1 GiB or after ten minutes. A pool can still keep a program waiting longer by sending one answer byte by byte.
- **Memory and time.** Shares stay in memory, about 48 bytes each `[estimate]`, and balances are added up from the first block each time. Both need a summary that the log commits to. The audit computes the payments of every job: 0.5 ms with 100 miners and 70 blocks, 46 ms with 1,000 miners and 700 blocks `[measured, one run]`. The log also has the payments of every job. With a new job every five seconds it grows by about 35 MB a day with 100 payees, and 290 MB with 1,000 `[estimate]`.
- **Shown to an outside person,** who sets it up from the documentation. This is part of the launch condition.

**Smaller limits:**

- If a miner's program sends a block and the pool crashes before it has the share, the pool finds the block at its next start. It counts as the miner's share only if there is no newer job and the log already names the miner.
- A reorganization of more than 100 blocks needs a restart of the pool. If the pool's node loses more than 100 blocks, the audit calls the next jobs a fault for good, and only a new log helps.
- A coinbase with more than about 434 payees leaves no room for the heaviest cluster of waiting transactions (1,875,000), which then waits for a block of somebody else `[computed]`.
- The first eight blocks' worth of work is shared by fewer people and is therefore paid better.

## 10. Trying it

You need two terminals, and a third one for the commands. All coins of this network are worthless.

```bash
cargo build --release -p devnet -p wallet -p mining-pool
target/release/pqr-devnet run /tmp/pqr-node     # first terminal
target/release/pqr-pool run /tmp/pqr-pool       # second terminal
```

Then make a wallet and mine for its address:

```bash
genesis=1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3
target/release/pqr-wallet new miner.txt --network regtest --genesis $genesis
target/release/pqr-wallet address miner.txt
target/release/pqr-pool mine <address> 200
target/release/pqr-pool account <address>
target/release/pqr-pool audit
```

The pool and the miners can also use different nodes, each with [`pqr-node`](./running-a-node.md). `mine` takes the port of the node as its last value, and `run` after its own port. [Miners on other computers](./mining-pool-remote.md#6-trying-it) can connect too.

`mine` can run several times at once, with different addresses. A few blocks are then `side_branch`: a block takes about 15 hashes here, so two miners can find one at the same height. With three miners at once, 125 of 129 blocks were in the chain `[measured, one run]`.

| Method | Answer |
| --- | --- |
| `getpoolinfo {}` | Network, rules, and counts of miners, shares and blocks |
| `getwork {locking_digest}` | The latest job: header, coinbase and its Merkle proof |
| `submitshare {job, locking_digest, nonce}` | The number of shares so far, and what the node says if it is a block |
| `getaccount {locking_digest}` | Work in the window, and credit (or advance as a negative number) |
| `getlog {from}` | The log from a byte position, in pages |
| `getworkblock {job}` | The whole block of a current job |
| `getparentblock {job}` | The whole block that a current job follows, and the number of its `job` if it is one of the pool's |

The format is that of the [node interface](./node-rpc.md). Error -32010 means that the pool has no job yet or cannot reach its node, and -32011 that a share is refused.
