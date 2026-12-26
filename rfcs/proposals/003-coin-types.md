# RFC Proposal: Coin Types for Shared Custody (`0x01`) and Swaps (`0x03`)

- **Target Open RFC:** `RFC-003`
- **Author(s):** `@richardmentormatch`
- **Assisted-by:** `Claude Code (Claude Opus 5.6)`
- **Status:** Draft Proposal. The two types and the points marked **decided** in §2 are the maintainer's decisions. The rest is a proposal.
- **Recognition Mode:** `Credit-Only (LEDGER.json credit_points; Base USDC paused during Testnet v0 sprint)`
- **Tracking:** [`#105`](https://github.com/post-quantum-reserve/core/issues/105) (coin types), [`#155`](https://github.com/post-quantum-reserve/core/issues/155) (conditional payments)

> **Nothing here is active.** Testnet v0 accepts only `0x00 SingleSig`. This RFC changes no rule in the [wave 2 specification](../specs/wave2-tier1-consensus.md) and no locked Lean file. §9 lists the changes that a later pull request must make. Each type needs its own admission under [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8(a), or it is left out before the Mainnet freeze.

---

## 1. Summary & Core Recommendation

Today one key controls a coin. Losing or leaking that key loses the coin, and two people cannot safely trade it against a coin on another chain. After launch the rules cannot change, so both gaps must be closed or accepted before then.

This RFC specifies two coin types:

- **`0x01` shared custody.** Up to 8 keys and up to 16 branches. Each branch reads "any `k` of these keys, after this wait".
- **`0x03` swap.** The claim key spends it with a secret, the refund key spends it from a fixed height, or both keys spend it together at any time.

Every condition is written out in the data that the address commits to. There is no script, no hidden branch and no condition on where the money goes.

A third type, the `0x04` payout list, is specified in §7 **only for a testnet trial**. It is dropped unless it passes four checks.

One signature for several coins of the same key (`#63`) is not part of this RFC. It is decided after Testnet v0 has run.

## 2. What Is Decided and What Is Proposed

| Point | Status |
| --- | --- |
| Two flat types, `0x01` and `0x03`. No type or rule for routed payments | [Decided](https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7997488971), 2026-12-23 |
| Keys written out as `scheme_id ‖ pk` | Decided, 2026-12-24 |
| The swap's hash lock is SHA-256 of a secret of exactly 32 bytes, with no other choice. Tag `0x31` is never assigned | Proposed, from the [inputs for this RFC](https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7994315359). The decision on `#105` names a hash lock, but not the hash or the length |
| Branches as "any `k` of these keys, after this wait", at most 16 of them, over at most 8 keys. Signing devices, not nodes, refuse useless branches | Decided, 2026-12-24 |
| A joint path in the swap, with the claim key different from the refund key | Decided, 2026-12-24. It may be dropped if it delays this RFC. It does not |
| Payout list `0x04`: specify now, try on the testnet, decide later | Decided, 2026-12-24 |
| Wallets refuse swaps with a short refund time | [Decided](https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7999432108), 2026-12-23. The numbers in §6.2 are proposed |
| A 32-byte salt in every `0x01` address (§4.4) | Decided, 2026-12-25, after a [second opinion](https://github.com/post-quantum-reserve/core/issues/629). The derivation is proposed |
| Byte layouts, branch order, error cases | Proposed |

## 3. Constitutional Compliance Check

- [x] Strictly 0% premine. Emission is untouched.
- [x] Hard, commodity-verifiable supply cap. Value rules (wave 2 §4.3) apply to every type unchanged.
- [x] Zero elliptic-curve / Shor-vulnerable assumptions. Only SHA3-256, SHA-256 and SLH-DSA are used.
- [x] Zero trusted setup.
- [x] Safe for permanent L1 ossification. There is no upgrade path and no admin key. §8.2 states what a later SHA-256 break would cost.
- [x] Permissive license compatibility. No new dependency.

Three sections need a closer look:

- **§1.3, no general-purpose contracts.** Each type has a fixed list of conditions. None can read other coins, loop or, apart from the `0x04` trial, restrict where money goes.
- **§1.5, savings without renewal.** Single-key coins and `0x01` coins without a wait never need attention. A branch with a wait is a condition the owner chose. If a later branch is weaker than the first one, the owner must move the coin before the wait ends to keep the stronger protection. Wallets must say so.
- **§1.6, spending authority.** Every way to spend is in the original conditions, and the address commits to all of them.

## 4. Technical Specification

### 4.1 Rules common to both types

Integers are little-endian. `key = scheme_id(1) ‖ pk(32)` is 33 bytes, and `scheme_id` must be `0x01` or `0x02` (wave 2 §2.4). Two keys are equal if all 33 bytes are equal. Comparison is bytewise from the first byte.

1. **Address.** `locking_digest = SHA3-256(0x30 ‖ template_tag ‖ params)`. The output on chain stays the ordinary 41-byte `Spendable`.
2. **Witness.** The spender shows `params` in full, says which path is used, and gives the signatures that path needs. A node recomputes `locking_digest` and compares it with the coin.
3. **Signed message.** Each signature covers the 228-byte `SighashPreimage` of wave 2 §4.4, with:
   - `scheme_id`: the scheme of **that signer's own key**;
   - `spend_branch_tag`: the number of the path used;
   - `witness_form = 0x00`.
4. **One encoding.** Trailing bytes, unknown path numbers, wrong order and wrong counts are rejected.
5. **Other rules stay.** Coinbase maturity, `min_spend_height`, `min_input_age_blocks`, value conservation and weight apply as for `0x00`. They are checked in addition to the waits and heights below.

`locking_digests_digest` in the message already commits to the full conditions of every coin spent. So a signature made for one path, coin or type is not valid for another.

**A coin with invalid conditions is locked forever.** The address is only a hash, so nodes cannot see bad conditions when the coin is created. They reject every attempt to spend it. That is why nodes refuse only what is unclear or unsafe to check, and why a signing device must validate `params` before it shows an address.

### 4.2 `0x01` shared custody

`params`:

| Field | Bytes | Rule |
| --- | --- | --- |
| `salt` | 32 | Any value (§4.4) |
| `key_count` = `n` | 1 | `1..=8` |
| `keys` | `33 × n` | Strictly increasing, so no key repeats |
| `branch_count` = `m` | 1 | `1..=16` |
| `branches` | `6 × m` | Each is `key_mask(1) ‖ threshold(1) ‖ wait_blocks(4)` |

For each branch:

- Bit `i` of `key_mask` stands for `keys[i]`. The mask is not zero and has no bit at or above `n`.
- `1 ≤ threshold ≤ popcount(key_mask)`.
- The pairs `(key_mask, threshold)` are strictly increasing over the list. The wait is not part of the order. Two branches with the same keys and threshold but different waits are therefore invalid. Nothing is lost, because the longer wait would add nothing.

Witness:

`0x01 ‖ params ‖ branch_index(1) ‖ signer_mask(1) ‖ signatures(7,856 each)`

A spend at height `h` of a coin created at height `h_create` is authorized if all of these hold:

1. `SHA3-256(0x30 ‖ 0x01 ‖ params) == prevout.locking_digest`.
2. `branch_index < m`.
3. Every bit of `signer_mask` is also set in the branch's `key_mask`, and `popcount(signer_mask) == threshold`.
4. There are exactly `threshold` signatures, in increasing order of key position. There is no separate count byte.
5. `h ≥ h_create + wait_blocks`, as a checked addition. A wait of 0 means at once.
6. Each signature is valid for its key, over the message with `spend_branch_tag = branch_index`.

Checks 2, 3 and 4 and the rules for `params` need only the witness, so they belong to decoding. Checks 1, 5 and 6 need the coin.

The message does not name the other signers. A signer approves the payment and the branch, not the group. If three people sign a "2 of 3" payment, any two of the signatures are enough. Whoever relays a transaction can thus replace the witness by another valid one, but `txid` does not cover the witness and does not change.

**What 16 branches can express.** "Any 4 of 8 now, or any 3 of 8 after a year" takes 2 branches. "Any 2 of these 3 and any 2 of those 3" takes 9. The same rule with groups of 4 takes 36, so it is **not** possible.

### 4.3 `0x03` swap

`params` is 106 bytes. With the two tag bytes, the hash input is 108 bytes and fits one Keccak block.

| Field | Bytes | Rule |
| --- | --- | --- |
| `hash_lock` | 32 | SHA-256 of the secret |
| `claim_key` | 33 | |
| `refund_key` | 33 | Different from `claim_key` |
| `refund_height` | 8 | A block height |

The keys are **not** sorted. Position gives each key its role.

| Path | `spend_branch_tag` | Witness after `0x03 ‖ params` | Condition |
| --- | --- | --- | --- |
| Claim | `0x00` | `0x00 ‖ secret(32) ‖ signature` | `SHA-256(secret) == hash_lock`, and `claim_key` signs |
| Refund | `0x01` | `0x01 ‖ signature` | `h ≥ refund_height`, and `refund_key` signs |
| Joint | `0x02` | `0x02 ‖ claim signature ‖ refund signature` | Both keys sign |

- The secret is exactly 32 bytes. The field has a fixed width, so no other length decodes.
- The claim path never expires. From `refund_height` on, claim and refund are both possible and the first one mined wins.
- `refund_height` is a height, not a wait. A wait would start when the funding confirms, so a late confirmation could push the refund past the other chain's deadline.
- The two keys must differ. Otherwise the holder of that one key could use the joint path without the secret and without waiting.
- The joint path can end a failed swap before `refund_height`. It is safe only in the order that §6.2 rule 6 gives. If the refund side made the secret, the claim side must first have its own coin on the other chain back.

### 4.4 The salt in `0x01`

Bitcoin signers can derive each other's future public keys from one shared code. SLH-DSA has no such derivation. Without a salt, every new address needs a new key from every device, and each device must check keys that it cannot derive. A dishonest computer could swap one at that point.

With a salt, the devices compare the policy once. Each later address uses the same policy with a new salt. A device derives that salt itself and computes the address, which takes two hashes and no new key.

- **Cost:** 32 bytes for each coin spent, about 0.2 % of a two-signature payment.
- **Benefit:** outsiders cannot link unspent coins of one policy. Spending shows the keys, so spent coins of one policy are linked.
- **Risk, loss:** a lost salt or policy is a lost coin. Wallets must derive salts from a backed-up secret, and every seed backup needs a copy of the policy and of that secret.
- **Risk, ransom:** a computer could choose a random salt, show the devices a correct address for it, and then withhold the salt. Nobody could spend the coin. Without a salt this attack does not exist. So a device must derive the salt itself and refuse any other.
- **Side effect:** a policy with one key and one branch is a single-key coin with a salt. `0x00` does not change.

**Leaving the field out would not remove salts.** Nodes accept a key that no branch names, and such a filler key already works as a salt. It costs 33 bytes and one of the 8 key places. The field does the same job in a form that a device can explain. It is always present, because an optional one would be a second form to specify and prove.

**One public derivation.** Recovery must not depend on one particular wallet, so all wallets use this one. It follows [`docs/wallet-format.md`](../../docs/wallet-format.md) §2:

```text
salt = SHAKE256("PQR-WALLET-SALT-V1" ‖ salt_secret ‖ network ‖ branch ‖ index), 32 bytes
```

- `salt_secret` is 32 random bytes that belong to the policy. Every device of the policy stores it. Whoever learns it can link the addresses if they also know the policy, but cannot spend.
- `network` (1 byte), `branch` (1 byte, `0x00` receive or `0x01` change) and `index` (4 bytes, little-endian) have the values of `docs/wallet-format.md`.
- Recovery searches each `branch` from index 0 and stops after 20 addresses in a row that were never used. So a wallet never gives out an address with 20 or more unused ones before it.
- A device refuses an index above 9,999. A dishonest computer can then skip ahead only so far that a full search still finds the coin. A policy that has used them all gets a new salt secret, and the devices compare the policy again.

Nodes accept any salt, including zero, and do not check how it was made. The swap needs none: its secret and keys should be new for each swap.

### 4.5 Sizes and limits

Computed by [`scripts/coin_types.py`](../../scripts/coin_types.py) for one input and one `Spendable` output:

| Spend | Witness bytes | Weight |
| --- | --- | --- |
| `0x00` single key, for comparison | 7,890 | 8,458 |
| `0x01`, one key | 7,932 | 8,500 |
| `0x01`, 2 of 3 | 15,854 | 16,422 |
| `0x01`, three devices: 4 keys, 3 branches, 2 signatures | 15,899 | 16,467 |
| `0x01`, 3 of 5 | 23,776 | 24,344 |
| `0x03`, claim | 7,996 | 8,564 |
| `0x03`, refund | 7,964 | 8,532 |
| `0x03`, joint | 15,820 | 16,388 |

- A custody witness is `37 + 33n + 6m + 7,856 × threshold` bytes.
- The largest `0x01` hash input is 396 bytes, or three Keccak permutations. One signature check takes about 3,850.
- **`extra_sig_weight` must be charged once per signature**, not once per input.
- With `extra_sig_weight = 0`, a block can hold at most 265 signature checks, one more than today's 264. The extra one comes from inputs with several signatures, which share the 40-byte input. The `#65` benchmark should use 265.

### 4.6 Test vectors

The digests are computed. The keys are filler bytes, not real public keys.

**C-1**, custody. `salt = [0x5a; 32]`. Keys in order: `01 ‖ [0xa1; 32]`, `01 ‖ [0xa2; 32]`, `02 ‖ [0xb1; 32]`, `02 ‖ [0xb2; 32]`. Branches:

| Index | Bytes | Meaning |
| --- | --- | --- |
| 0 | `05 02 00000000` | keys 0 and 2, at once |
| 1 | `06 02 00000000` | keys 1 and 2, at once |
| 2 | `09 02 00000000` | keys 0 and 3, at once |
| 3 | `0a 01 44030400` | key 1 or key 3 alone, after 262,980 blocks (about a year) |

`locking_digest = b179a1a17323569f637a46c626b9dd2284dcee416df045d279b8fc1e4f6830a1`

**X-1**, swap. `secret = [0x07; 32]`, `claim_key = 01 ‖ [0xc1; 32]`, `refund_key = 02 ‖ [0xd1; 32]`, `refund_height = 100,000`.

- `hash_lock = 4bb06f8e4e3a7715d201d573d0aa423762e55dabd61a2c02278fa56cc6d294e0`
- `locking_digest = 3e9609297545a1710f41c7e7a0103d613705bfeaed85ca2d8fadb66afb069d62`

**W-1**, wallet derivations (§4.4 and §6.1), not consensus. `salt_secret = [0x42; 32]`, testnet (`0x01`), receive (`0x00`), index 7, and the keys and branches of C-1.

- `salt = 33da5083fb579e5f97eba901dfa8c1facbeac7fb2d6bc024c2e936c068c7cefa`
- `policy_code = c450294a95bf99725df513bf18f9a6eb56a7915f491c97bbd21a76dc9dbe8b9f`

**Required cases that must be rejected**, unless marked valid:

- *Custody keys:* 0 or 9 keys; keys out of order; a repeated key; an unknown `scheme_id`; a key that no branch names (valid).
- *Custody branches:* 0 or 17 branches; an empty mask; a bit past the last key; threshold 0; a threshold above the number of keys in the mask; branches out of order; the same mask and threshold twice.
- *Custody witness:* a branch number that does not exist; a signer outside the branch; one signer too few or too many; one signature too few or too many; signatures in the wrong order; a spend on the last branch (valid).
- *Waits:* one block early (reject) and exactly on time (valid); a wait of 65,536 blocks, which catches a 16-bit field; a branch with more keys and a shorter wait (valid).
- *Messages:* a signature moved to another branch, input, coin or type; a message carrying another signer's `scheme_id`.
- *Swap:* equal keys; secrets of 31 and 33 bytes; a wrong secret; a refund one block early (reject) and on time (valid); a claim before, at and after the refund height (valid); an unknown path number; a joint spend with one signature, or with the two in the wrong order.
- *Both types:* trailing bytes; `params` that do not match the coin; a payment without a fee whose child pays the fee (valid).

## 5. Why These Shapes

| Alternative | Why not |
| --- | --- |
| One unified type with branches that carry a wait, a height or a hash lock | It allows 83 of 111 two-key shapes that nobody asked for, each of them permanent. In a draft Lean model it also took 21 % more lines ([#105](https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7997488971)) |
| Flat "k of n" only | It cannot say "device 1 with device 2 or 3". On three devices it needs 4 signatures to survive a loss, a theft or a broken signature family. The branch list needs 2 |
| Listing every exact group of signers | "4 of 8 now, or 3 of 8 after a year" takes 126 branches instead of 2 |
| A Merkle tree of branches | It hides unused branches from the other party, who must see them all. It saves 16 bytes on the three-device policy |
| A separate `0x02` delay type | The wait in each `0x01` branch does this. `0x02` is not used and stays invalid |
| A choice of hash, or SHA3-256 for the swap | Bitcoin can check SHA-256 but not SHA3-256 |
| A single "cancel" key in the swap | Its holder could cancel a payment that is still valid |
| Nodes that refuse useless branches | Every extra reason to reject is another way to lock money forever |

**Three devices, two signature families.** Device 1 holds a SHA-2 key A1, device 2 a SHAKE key B1, and device 3 holds A2 and B2. The branches are A1+B1, A2+B1 and A1+B2. The owner keeps the coin after any one of these: one device lost, one device stolen, or one signature family broken. An exhaustive check of a small model gave this result. It treats devices and families as whole units and is not a proof. A2+B2 is left out because device 3 could then spend alone. C-1 above adds a recovery branch to this policy, which device 3 could use alone after a year.

**Routed payments.** They work in two steps with these types: a `0x01` coin holds the payment first, and a pre-signed move takes it into a `0x03` coin. Locks get longer at each hop ([#105](https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7997488971)). There are two things these types can never do: channels in which the newest state simply replaces older ones, and locks based on elliptic-curve points.

## 6. Rules for Wallets and Signing Devices

**None of this is a consensus rule.** Nodes do not check it.

### 6.1 Shared custody

1. **Validate before receiving.** Check every rule of §4.2 before showing an address. Warn about a key that no branch names: it is valid, but it can never sign.
2. **Refuse useless branches.** A branch is useless if every group of keys that can use it can also use some other branch with an equal or shorter wait. With 8 keys there are 255 groups, so a device can check them all. Comparing branches in pairs is not enough: "2 of A, B, C" is useless next to the branches A+B, A+C and B+C, though no single one of them covers it.
3. **Show every branch in words**, with its keys, families and wait, and name the weakest one. A device marks its own keys and warns if fewer devices than signatures can use a branch, because one of them holds several of its keys.
4. **Compare the policy once, in full.** The screens of all devices show the same 256-bit code, as 64 hexadecimal digits. A shorter code is weaker: whoever passes the keys between devices can search for two policies with the same code, and 64 bits fall to about 2³² tries. The code covers the salt secret, the network, the keys and the branches (`params` after the salt). Without the network, devices set to different networks would show the same code but different addresses:

   ```text
   policy_code = SHAKE256("PQR-WALLET-POLICY-V1" ‖ salt_secret ‖ network ‖ n ‖ keys ‖ m ‖ branches), 32 bytes
   ```
5. **Say what a wait does not do.** It starts when the coin is created. It does not stop a thief who holds a branch without a wait.
6. **Derive the salt on the device,** from the stored salt secret and an address number (§4.4). Refuse an address with any other salt, whoever asks. This holds for receive addresses and for change.
7. **Back up the whole policy.** Every backup holds the keys, the branches and the salt secret. A seed alone does not recover the coins.

### 6.2 Swaps

1. **Use a new secret and new keys for every swap.**
2. **Check the secret's length on the Bitcoin side** with `OP_SIZE 32 OP_EQUALVERIFY`. Otherwise a 33-byte secret could claim the bitcoins while our side rejects it, and one party could take both.
3. **Wait until the funding is buried.** Whoever funds second first waits until the other funding is buried. Whoever made the secret waits until the second funding is buried before showing it. On our chain, "buried" means under the work of at least **4,320 normal blocks**, about six days. A normal block is one at the difficulty that fits the usual hashrate. A wallet may accept less only if it names the weaker assumption, such as "nobody will rent more hashrate than the network has for one hour to take this amount".
4. **Require a long refund time.** At least **6,000 blocks** are left before `refund_height` when the secret is first shown. If difficulty at that moment or the hashrate of the last day is below its usual level, more are needed, as the table below shows. If too few are left, do not show it. At least **15,000 blocks** lie between the funding and `refund_height`, so that both waits still fit when hashrate falls to 70 %. The lock on the other chain ends only when a refund at `refund_height` is buried as in rule 3.
5. **Claim as soon as rules 3 and 4 allow it,** and treat `refund_height` as a hard stop.
6. **A joint signature counts as used once you hand it over.** Nothing on the chain shows that the other side holds it.
   - Give up the claim only if you made the secret, nobody else knows it and you will never show it, or after your own coin on the other chain is back and buried.
   - Give up the refund only after the other coin is yours and buried.
7. **Save several signed refunds with rising fees** before funding. The signature fixes the fee, so a single refund could get stuck.
8. **Show the terms on the signing device:** both roles, the amount and `refund_height`. The device recomputes the digest from the terms.
9. **Do not use swaps for savings** (§8.2).
10. **No swap in which our coin has the longer lock** until hashrate is steady. A large jump in hashrate makes our blocks arrive too fast, and the longer lock runs out early.

**Where 4,320 and 6,000 come from.** Someone with most of the hashrate has two attacks. Cost gives no safe number against either, since the attacker also earns the block rewards. So both rules rest on time. The longest documented case we use is Ethereum Classic on 29 August 2020: a reorganization of over 7,000 blocks, [about two days of mining](https://www.theblock.co/linked/76431/). The proposal is to withstand 3 times the hashrate that the difficulty was set for, during two days. 3 times the hashrate for two days is the work of 4,320 normal blocks. Both limits follow from that one amount of work.

*Removing the funding (rule 3).* The funder mines a private branch that starts before the funding and spends the same money elsewhere. They publish it once the secret is shown. The claim is then worthless, and the secret still opens the other coin. This needs a majority only for as long as it takes to outwork the blocks on top of the funding. With 3 times the hashrate and a funding 30 blocks deep, that is about 20 minutes. So the funding needs all 4,320 blocks of work on top.

*Blocking the claim (rule 4).* The attacker keeps the claim out of the chain until the refund opens. They then take the refund here and use the secret on the other chain. More confirmations of the funding do not help against this one, because the refund height is fixed. The attacker mines a private branch without the claim. They can stop mining, hold the finished branch and publish it later. It still wins as long as it holds more work than the public chain. They can also give almost every block a time within minutes of publication, because wave 2 §3.2 lets up to six blocks share one second. The later that time, the lower the difficulty, and the more blocks the same work gives. The worst case is a branch published just before the public chain has caught up. With `w` = work / 1,440, it has about `1,440 × log₂(1 + ln 2 × w × 2^w)` blocks:

| Attacker's hashrate | Work in normal blocks | Most blocks on the branch |
| --- | --- | --- |
| 1 times, two days | 1,440 | 1,807 |
| 2 times, two days | 2,880 | 3,903 |
| 3 times, two days | 4,320 | 5,962 |
| 10 times, two days | 14,400 | 18,422 |

The limit is rounded up to 6,000. At the normal rate that takes a little over eight days.

*When difficulty has fallen.* The same work then gives more blocks, and the slower public chain takes longer to catch up. When a wallet is about to show the secret, it looks up the difficulty and measures the hashrate of the last day: the work of the blocks mined in that day, divided by 720 normal blocks. It takes the lower share and rounds it down to a row. Below 40 % it does not show the secret:

| Difficulty or hashrate, share of the usual | Most blocks on the branch | Blocks that must be left |
| --- | --- | --- |
| 100 % | 5,962 | 6,000 |
| 90 % | 6,627 | 6,700 |
| 80 % | 7,443 | 7,500 |
| 70 % | 8,469 | 8,500 |
| 60 % | 9,801 | 9,900 |
| 50 % | 11,609 | 11,700 |
| 40 % | 14,227 | 14,300 |

Difficulty alone is not enough, because it needs days to follow a fall in hashrate. Two days after a fall to 45 %, difficulty is still at about 73 %. That row asks for 8,500 blocks, but a branch can reach about 11,800.

`[estimate]`: one historical case and a smooth model of difficulty do not bound what an attacker could do. The table also assumes that hashrate has not just fallen below the chosen row, and does not do so afterwards. If it does, a held branch wins for longer. If it falls to 40 % just after the secret is shown, such a branch can reach about 12,300 blocks. The side with the refund can cause part of such a fall by switching off their own miners. An attacker with 10 times the hashrate, or one who lasts longer than two days, defeats both limits.

**Where 15,000 comes from.** Rule 3 counts work and rule 4 counts blocks, so the two numbers cannot simply be added. At 70 % of the usual hashrate and difficulty, burying the funding takes 6,172 blocks. With the 8,500 blocks of rule 4 that makes 14,672, rounded up to 15,000. If hashrate falls further, the swap stops: too few blocks are left, and rule 4 forbids showing the secret. Both sides then take their coins back. A longer lock would let a swap finish at a lower hashrate, but it would also hold the coins for longer when a swap fails.

**The lock on the other chain must be longer still.** If it ends before `refund_height`, the side that made the secret can take back its coin there and still claim here. A claim never expires, so they can also do this later, with a private branch that replaces the refund by their claim. It wins until the work on top of the refund exceeds theirs. So the refund must be buried like the funding before that lock ends. At the normal rate, 15,000 blocks take about 21 days. At 40 % they take about 23.5 days. Burying the refund takes 6 more days, or 15 at 40 %. That makes about 27 days, or about 38.5 at 40 %. Added to that come a Bitcoin chain that runs fast, the time until our funding is mined and the time to claim there. If our hashrate falls below 40 % for long, this margin can run out. The maker of the secret can cause part of such a fall by switching off their own miners. `[estimate]`: 40 % is an assumption.

**Where rule 6 comes from.** [`scripts/coin_swap_search.py`](../../scripts/coin_swap_search.py) tries every order of moves in a small model of both chains. An earlier form of the rule only forbade joint signatures once the secret was known. It loses both coins in all four cases (each side honest, each side as maker of the secret). With the rule above, the search finds no loss. The model leaves out reorganizations, blocked claims and fees.

The earlier values of 144 blocks here and 228 on Bitcoin remain useful for testnet trials, where the coins have no value.

## 7. Trial Type: `0x04` Payout List

**Specified for a testnet trial only.** It is kept for Mainnet only if it passes the four checks in §7.4 before the single re-lock pass. If it is dropped, no tag is reserved for it.

### 7.1 Purpose

A payout-list coin can be spent without a signature, but only into the outputs that were fixed when it was made. From a set height on, one named key can take what is left. One coin can then stand for a tree of many users, each of whom can leave without anyone's permission. It is a much reduced form of [BIP 119](https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki): no script and no choice between outcomes. A list cannot contain its own hash, so every tree ends.

### 7.2 Rules

`params` is 73 bytes: `outputs_digest(32) ‖ sweep_key(33) ‖ sweep_height(8)`. `outputs_digest` is the existing `0x25` digest (wave 2 §4.4.1) of a list of outputs. A `sweep_height` of `2⁶⁴ − 1` is never reached in practice, so it switches the sweep off. It needs no rule of its own.

The witness starts with `0x04 ‖ path(1) ‖ sweep_key(33) ‖ sweep_height(8)`, which is 43 bytes. Only the sweep adds more. The node rebuilds `params` with the digest in the last column and compares the hash with the coin.

| Path | Number | Conditions | `outputs_digest` used |
| --- | --- | --- | --- |
| Unfold | `0x00` | The transaction has exactly one input, `min_spend_height == 0` and `min_input_age_blocks == 0`. No signature | The transaction's own |
| Open | `0x01` | None. No signature | That of an empty list |
| Sweep | `0x02` | `h ≥ sweep_height`, and `sweep_key` signs with `spend_branch_tag = 0x02` | Given in the witness (32 bytes), followed by the signature |

- **Exactly one input.** Otherwise two coins with the same list could be spent together into one set of outputs, and the value of the second would go to the spender or the miner. The three conditions also make the transaction's `txid` predictable, so later payments can be signed before the tree unfolds.
- **The open path** exists because an unfold cannot add a fee input. The last list can hold a small open coin, and anyone can spend that to pay the fee for both. This needs nodes that relay a parent without a fee together with the child that pays for it, and that relay the small coin. The current [relay rules](../../docs/mempool.md) refuse both. Without such relay, each list must pay its own fee in advance, by holding more than it pays out.
- **Nodes do not compare the coin's own amount with the list.** The digest covers the amount of every output on the list, but not what the coin holds. If the coin holds less than its list pays out, it can never unfold. If it holds more, the rest is a fee. Wallets must check this.

The digest of the empty list is `eed2545078b627e612d6f58033d7433229902a799af2ca5bbaef94d2b4dec0e5`.

**Vector L-1.** One output, `Spendable { amount: 9,000, locking_digest: [0xcc; 32] }`, `sweep_key = 01 ‖ [0xe1; 32]`, `sweep_height = 200,000`.

- `outputs_digest = f4ff877d5e261b07d884664d2fa469ea79f80e44e509c7f379f56e05b951bc6d`
- `locking_digest = 9165eaef9362c78aed126cdb6b68e4def3b35f1d8bd23e01d70737ec5ae5fa8a`

**Must be rejected:** an unfold with two inputs, with another output order, with another output, or with a height or age lock; a sweep one block early; an open spend of a coin whose list is not empty.

### 7.3 Known costs

- An open input weighs 83. A block could hold about 25,255 of them, against 264 inputs today. Each is one database lookup and one deletion, and this has not been measured.
- A sweep weighs 8,499. In a tree of 7 levels with 8 branches at each, one user who leaves alone can force the operator to sweep 49 coins one by one, about eleven times the user's own cost `[estimate]`.
- Coins inside a list with a sweep height must be renewed before that height. Wallets must never present them as savings (Constitution §1.5).
- "No unnecessary features at genesis" (Constitution §1.3) is the best argument against this type. It mainly serves payment services built on top.

### 7.4 The four checks

1. An independent team runs a payment service on it on the testnet with at least 10,000 test users, and says why trees of pre-signed transactions were not enough.
2. A forced exit of all users finishes inside the exit window, with the operator switched off and blocks half full. Before that test, the testnet nodes either relay a parent without a fee together with its child, or the lists pay their fees in advance (§7.2).
3. The worst block of open inputs validates within 500 ms on ordinary hardware. The test starts with a cold disk cache and a coin database of realistic size, because each input is a random read from disk.
4. The one-input rule is proved in Lean and reviewed by two outsiders. In addition, either one signature for several coins (`#63`) is admitted, or the operator's cost above is shown to be acceptable.

## 8. Adversarial Threat Model & Trade-Offs

### 8.1 Attacks and what stops them

| Attack | Defence | What remains |
| --- | --- | --- |
| A hidden third way to spend | Every condition is in the hash input, which has one encoding. Two different sets of conditions with one address are a SHA3-256 collision | The other party must recompute the digest |
| One key counted twice | Keys strictly increase, and `signer_mask` names positions | Two keys can still belong to one person |
| A branch that needs nobody | Empty masks and threshold 0 are invalid | — |
| Moving a signature to another path, coin or type | The message covers the path number and every coin's conditions | — |
| A computer that swaps a cosigner's key | Devices compare the policy once, in full, and store it | Setup is the critical moment |
| A computer that withholds a salt | The device derives every salt itself (§6.1) | A device that skips this rule |
| Removing a swap's funding with majority hashrate | A deep funding (§6.2) | A stronger or longer attack than assumed |
| Blocking a swap claim with majority hashrate | A long refund time (§6.2) | A stronger or longer attack than assumed |
| Replacing a swap's refund by a late claim with majority hashrate | A lock on the other chain that outlasts the burial of the refund (§6.2) | A stronger or longer attack than assumed |
| A block full of costly signature checks | Weight. At most 265 checks | The `#65` benchmark is still open |
| Larger unspent-coin set | None needed: every type is a 41-byte output with the same surcharge | — |

A quantum attacker who sees the unused public keys in a witness gains nothing known against hash-based signatures.

### 8.2 What the swap assumes about SHA-256

The swap is the only rule in which consensus uses SHA-256 directly. `SLH-DSA-SHA2-128s` also depends on it, but a holder can choose the SHAKE family instead.

| If this fails | Swap with another chain | Payment for data on our chain (`#155`) |
| --- | --- | --- |
| An outsider finds the secret from `hash_lock` | No theft: the claim also needs the claim key | The same |
| The claimant finds a secret nobody gave them | They can take that one coin before the refund | They can take that one payment without delivering |
| The claimant prepares two secrets with one hash | Harmless if both chains use SHA-256 and check for 32 bytes | The seller can publish the wrong one. The recipe for `#155` must prevent this outside consensus |

The loss is limited to coins that are locked in a swap at that time. Supply rules and other coins do not depend on it. After such a break, swaps could no longer be used safely, and no replacement could be added. Swaps should therefore be short-lived and never hold savings.

### 8.3 What this design gives up

- Policies that need more than 8 keys or 16 branches.
- Privacy of unused branches once a coin is spent.
- Small transactions: each signature is 7,856 bytes, so a "3 of 5" spend weighs almost three times a single-key one.
- Recovery from a mistake: a wrong policy or a lost salt secret cannot be repaired.

## 9. Changes Needed Later

This RFC makes none of these changes. They come in one re-lock. The whole-block spec that it had to wait for (`#528`) is locked. They need new versions of the wave 2 file and the `spec-lock-approved` label.

**This RFC is not a rule.** RFCs are not in the specification manifest. The rules of an admitted type must stand in full in wave 2 and in a locked Lean file.

| Where | Change |
| --- | --- |
| Wave 2 §1 W2-C(2), §4.2, §4.4 | Admit the template tags, their witnesses and their `spend_branch_tag` values. Say that `scheme_id` in the message is the signer's own |
| Wave 2 §6.1 | If a type gets a Lean spec of its own, add it to the eight specs that the registry must list, and register that spec and its vectors in `lean/consensus-registry.yaml` |
| Wave 2 §2.4, `ARCHITECTURE.md` §8(b) | List SHA-256 as a direct use, with test vectors and a second implementation |
| Wave 2 §4.5 | Charge `extra_sig_weight` per signature. Raise the limit from 264 to 265 signature checks. The limit of 264 inputs stays |
| `CodecSpec.lean` | New witness and lock constructors, layouts and limits. The statement that every lock is `SingleSig` changes |
| `SpendSpec.lean` | `authorized`, `InputRules` and the key-binding statement cover several signers, waits, heights and the secret. `Env` gains SHA-256 |
| `WeightSpec.lean` | One entry in `schemes` per signature, not per input, and the new limit |
| `ValidBlockSpec.lean` | `txMeasure` and `encodedWeight` read one scheme from each witness. They need one per signature. `BlockLimitsStmt` counts witnesses, one per input, so its 264 stays. Its comment calls them signatures, whose limit becomes 265 and needs a statement of its own |
| `crates/core-types`, `crates/node`, wallet | Decoder, rules and signing. The stored coin entry already holds what is needed |
| **Only if `0x04` is kept or tried** | An input without a signature breaks four stated facts: the limit of 264 inputs, the limit of 4,049 new `Spendable` outputs (`SpendableBoundStmt`, `BlockLimitsStmt`; with three open inputs such a block can create 4,095), "every `Spend` has at least one signed input" (wave 2 §4.2), and the limit on burn data per signature (`BurnBytesStmt`) |

**Trial on the testnet.** Testnet v0 admits only `0x00`. A later testnet build has to admit `0x01` and `0x03`, with `0x04` behind its own switch.

**Statements to lock for the two types.** Each needs a proof, a refutation of a plausible wrong rule, and vectors:

1. A coin with custody conditions is spent only along a listed branch, after its wait, with valid signatures from `threshold` different keys of that branch. The only alternative is a named SHA3-256 collision.
2. A coin with swap terms is spent only by the claim, the refund or the joint path as in §4.3, or by a named collision.
3. Equal digests mean equal conditions, or a named collision.
4. Each witness and each set of conditions has exactly one encoding.
5. Every spend that meets the listed conditions is accepted. No unlisted rule can lock a coin.

## 10. Verification Artifacts

- [`scripts/coin_types.py`](../../scripts/coin_types.py) is a small reference model of the layouts and conditions, with signature checks left abstract. It computes the digests, the sizes and weights, and the limits of §6.2.
- [`scripts/test_coin_types.py`](../../scripts/test_coin_types.py) runs in CI. It requires the table rows and sentences that hold those values to be in this text word for word. It builds the three address digests from bytes written out by hand, tests the reject cases that need no real signature, and tries every 1- and 2-branch policy over three keys. It also runs the attack of §6.2 rule 4 block by block with the exact difficulty rule, for eight publication times, the length of a swap at four hashrates, and that attack after hashrate fell to five levels at three moments before the secret is shown. Signatures in the wrong order, or moved to another branch or coin, need real signatures, so the model cannot reject them. Other numbers here, such as the branch counts in §4.2 and §5, are not checked by CI.
- [`scripts/coin_swap_search.py`](../../scripts/coin_swap_search.py) is the search behind §6.2 rule 6. The same tests run it.

**These are tests, not proofs.** The draft Lean model mentioned in §5 covered an earlier form that listed exact groups of signers and had no joint path. It does not cover this version. There is no Rust code yet.

## 11. Open Question

**The three swap limits** of 4,320 blocks of work on the funding, 6,000 blocks before the refund and 15,000 blocks in all (§6.2). When difficulty or hashrate is low, the second one rises. They are advice, so they can be changed at any time, also after launch.
