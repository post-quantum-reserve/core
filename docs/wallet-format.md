# Wallet formats for Testnet v0

- **Status:** Draft for Testnet v0 ([#96](https://github.com/post-quantum-reserve/core/issues/96), [#162](https://github.com/post-quantum-reserve/core/issues/162), item T6 of the [testnet work list](./roadmap.md#testnet-work-list)). Pre-launch: no coin exists yet.
- **Scope:** how a wallet makes keys from one seed, writes addresses and seeds as text, and passes a transaction to a signer. None of this is a consensus rule. Coins stay valid whatever wallet format their owner uses.
- **Code:** [`crates/wallet`](../crates/wallet) (Rust, program `pqr-wallet`), [`crates/wallet-online`](../crates/wallet-online) (program `pqr-wallet-online`, section 7) and [`wallet_reference.py`](../crates/wallet/scripts/wallet_reference.py) (Python). The Python program shares no code with the others. It writes [test vectors](../crates/wallet/tests/fixtures/wallet_vectors.txt). CI checks that the file is what it writes, and that the Rust wallet gives the same keys, addresses, recovery texts and signed transaction.

Integers are little-endian. `‖` joins bytes. The transaction encoding, the domain tags and the signed message come from [wave 2](../rfcs/specs/wave2-tier1-consensus.md) §§2 to 4.

## 1. Choices that can still change

| Choice | Now | Why |
| --- | --- | --- |
| Default signature scheme | `SLH-DSA-SHAKE-128s` | Every address already depends on Keccak, so such a coin depends on one hash family instead of two. The price is speed: on a computer with SHA-256 instructions, `SLH-DSA-SHA2-128s` was about 7 times faster. The testnet should measure signing times on phones and small computers before Mainnet wallets settle this |
| Prefixes `tpqr` and `rpqr` | Test networks only | Mainnet's prefix is chosen with the coin's final name |
| Salt in each address | None | Decided for shared custody (`0x01`), see section 3 |
| Wallet file | Not encrypted | Test coins have no value. Mainnet wallets need encryption |

## 2. Keys

A wallet has one secret, a **seed** of 32 random bytes from the operating system.

A **key path** says which of the seed's keys is meant. It has 6 bytes:

| Field | Bytes | Values |
| --- | --- | --- |
| `scheme` | 1 | `0x01` `SLH-DSA-SHA2-128s`, `0x02` `SLH-DSA-SHAKE-128s`, as on the chain |
| `branch` | 1 | `0x00` receive (addresses given to others), `0x01` change (the rest of a payment) |
| `index` | 4 | 0, 1, 2 and so on |

The network byte is `0x01` for the testnet and `0x02` for a local test network (regtest). `0x00` is reserved for Mainnet, and no program offers it yet.

```text
SK.seed ‖ SK.prf ‖ PK.seed = SHAKE256("PQR-WALLET-KEY-V1" ‖ seed ‖ network ‖ key path), 48 bytes
(SK, PK)                   = slh_keygen_internal(SK.seed, SK.prf, PK.seed)      FIPS 205, algorithm 18
locking_digest             = SHA3-256(0x30 ‖ 0x00 ‖ scheme ‖ PK)
```

- All keys are independent. Whoever learns one secret key learns nothing about the seed or the other keys, unlike in Bitcoin's non-hardened derivation.
- There is no public key from which a program without the seed could derive addresses. A watch-only wallet or a shop needs a list of addresses made in advance.
- There are no accounts. Someone who wants separate accounts makes separate seeds.
- A receive address should be used once. Reuse is safe for the key, but it shows that the payments belong together.

## 3. Text

Addresses and seeds are [Bech32m](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) texts over 33 bytes: a version byte `0x00` and 32 bytes of data.

| Text | Data | Testnet prefix | Regtest prefix | Length |
| --- | --- | --- | --- | --- |
| Address | `locking_digest` | `tpqr` | `rpqr` | 64 |
| Recovery text | seed | `tpqrseed` | `rpqrseed` | 68 |

A reader accepts lower case or upper case, but no mixture. It refuses a wrong checksum, an unknown prefix, another network, another version, another length and a spare last bit that is not 0. The checksum finds every error in up to 4 characters, and misses other errors about once in a billion.

A **salt** would let one key stand behind several addresses that nobody can link. It would come with a new coin type, whose locking digest covers the salt. An address would still be a 32-byte digest, so this format would not change. The [draft RFC for coin types](../rfcs/proposals/003-coin-types.md) proposes that type (`0x01`) and one derivation for the salt in its §4.4. That derivation also holds for a policy with one key. Such a coin needs more than the recovery text of §5: the backup must also hold the policy and the salt secret.

## 4. Signing requests

A signer may run on a computer without a network connection. It gets a **signing request**:

| Field | Encoding |
| --- | --- |
| Magic | `PQRSIGN1` in ASCII |
| `genesis_id` | 32 bytes |
| Transaction without witness | `BaseTx`, a spend |
| Sources, one for each input in order | `compactSize` count, then `amount` (8), `locking_digest` (32) and key path (6) of the spent output |
| Change claims | `compactSize` count, then output number (4) and key path (6) |

The signer trusts none of it. It refuses a request that

- is for another genesis than its wallet, which has the genesis ID stored,
- does not describe each input exactly once, or spends an output twice,
- pays out more than its inputs hold, or adds up to more than all coins,
- has more than one burn output,
- names a key whose locking digest is not the one of the spent output.

It then shows every payment, the change, every burn and the fee. The last line is the total that leaves the wallet, which is the inputs without the change, and the number of payments. A request with many outputs can push a payment off the screen, but not this line. Then the signer asks.

An output counts as **change** only if the signer derives its locking digest from a key on the change branch with an index up to 9,999. Every other output is shown as a payment, so a false claim cannot hide one. The first claim for an output counts, and later ones are ignored. The limit is there because a signer does not know which indexes the wallet has used (section 5).

The amounts of the spent outputs come from a computer that may lie. They are part of the signed message, so a false amount makes the signature invalid on the chain and cannot hide a higher fee.

**Signatures.** Pure `SLH-DSA` with an empty context over the 32-byte message, in the deterministic variant (`opt_rand = PK.seed`). Anyone with the seed can compute a signature again and compare it, which shows that a signer has not hidden data in it.

A computing error during signing can produce a signature that lets others forge more, once they also have a correct one of the same transaction. Verifying is not enough, because most of these wrong signatures are valid ([RFC 9814](https://www.rfc-editor.org/rfc/rfc9814.html#section-5), section 5). So the signer makes each signature twice, and returns it only if both are equal and valid. This finds an error unless it happens in both runs in the same way. It doubles the signing time.

## 5. Recovery

The recovery text and the genesis ID are enough to find every coin of today's single-key type.

A program that restores a wallet searches the chain for the keys of both schemes on both branches. It starts with the indexes 0 to 19 of each and always keeps 20 unused indexes after the last used one. "Used" means that an output with its locking digest was ever on the chain, spent or not. A wallet therefore never gives out an address with 20 or more unused ones before it.

Two cases are not covered. In both, 20 addresses in a row count as unused again, and coins on later addresses are out of reach:

- A reorganization removes the blocks that used them. This can happen to a miner who takes a new address for each block, because mining rewards of a removed block do not come back.
- Payments to them waited for a block and got lost, for example because the node restarted. The wallet counts addresses in waiting payments as used (section 7).

The coins are not lost: a search with a larger number than 20 finds them.

Making 80 keys took about 8 seconds on one core of our cloud test machine.

If a wallet broke this rule, a full search still finds every coin that a signer called change. It tries the indexes 0 to 9,999 on the change branch for both schemes, which would take about half an hour at that speed. A wallet that has used them all needs a new seed.

The search is in [`scan.rs`](../crates/wallet/src/scan.rs). It can go on from an earlier search ([section 8](#8-the-saved-scan)) and then finds the same as one from the first block, so using a wallet and restoring it are the same. `pqr-wallet address` prints any index it is asked for, for tests and for signers without a network connection.

## 6. Payments

A wallet that knows its coins builds a signing request like this ([`pay.rs`](../crates/wallet/src/pay.rs)):

- **Coins.** The largest first, because each input needs a signature of 7,856 bytes, and at most 33. A larger payment would not fit into the 262,144 bytes that nodes pass on to each other ([OPEN-6](./p2p-wire.md)). A mined coin waits for 720 blocks. The rest goes to the first unused change key.
- **Fee.** By default the [rate](./node-rpc.md#getfeerate-blocks) that gets a payment into one of the next 3 blocks if nothing better comes. Without a queue that is the least that nodes pass on, 1 atom for each unit of weight ([mempool](./mempool.md#2-what-a-node-keeps)): 0.0000897 PQR for one input and two outputs. A payment instead of an older one pays at least the older one's fee and the lowest rate, because it has to pay for both, and no less for its weight than the older one. Change below 7,930 atoms (0.0000793 PQR) goes to the fee, because nodes do not pass on such an output, and spending it would cost more than it holds. The wallet refuses to pay less than that for the same reason.
- **Order of outputs.** Sorted by locking digest, so that the order does not show which one is the change.
- **`min_spend_height`** is the height of the next block. If a payment could also go into an earlier block, a miner could gain by replacing the tip to take its fee.

## 7. A wallet with a node

`pqr-wallet-online` uses a [node on the same computer](./node-rpc.md). It is a program of its own, so that the signer `pqr-wallet` contains no network code. Both read the same wallet file.

| Command | What it does |
| --- | --- |
| `balance` | Says how much can be spent in the next block, how much was mined less than 720 blocks ago, and how much comes from payments that wait for a block |
| `receive` | Prints the first receive address that was never used. This keeps the rule of section 5 |
| `send` | Shows the payment as `pqr-wallet sign` does, asks, signs, writes the transaction to a file and gives it to the node |
| `send … --instead-of <file>` | The same, but the new payment spends all coins of the one in the file, so that they cannot both go through |
| `submit` | Gives such a file to the node, or says in which block the payment already is, or that a block spent its coins in another payment. Refuses if another payment that waits spends the same coin, because the node could drop that one |

- **Only what the chain says is stored.** `balance`, `receive` and `send` save what they have read of the chain in a file next to the wallet file, and the next one reads only the new blocks ([section 8](#8-the-saved-scan)). `submit` has no wallet file. If the node refuses the payment, it reads the whole chain.
- **Payments that wait** for a block count as if they were in the next one. The wallet does not choose their coins again, and does not spend their change before they are in a block.
- **A payment that does not arrive** may be lost, for example because the node keeps waiting payments in memory only. Submit its file again. If the node refuses it because of a low fee, raise the fee as in the next point.
- **Paying anew can pay twice.** A signed payment never expires. Even if the node refuses it and no block contains it, it can go through later, when somebody who has seen it sends it again. A new payment may use other coins, and then both go through. So use `send --instead-of` with the file of the old one. This also raises the fee of a payment that still waits. It refuses if the new payment would cancel another one of this wallet that waits for a block, for example because the old one never arrived and the other one took its coin. It also refuses if one of the old coins cannot be spent now, for example because a block has spent it.
- **"Not paid"** means that a block spends a coin of this payment in another one, so this one cannot go through unless a reorganization removes that block. The message names the other payment. If both were meant to pay the same thing, the other one has paid it, so do not pay anew. This happens when one was sent instead of the other, directly or over several steps, and either of them can be the one that went through. Otherwise it is safe to pay anew when some more blocks have followed. A payment that spends the change of a payment that was not paid cannot go through either, but the wallet does not say so. If the payment before it can still go through, submit that one first.
- **Fee.** As in section 6. `--within <blocks>` changes the 3 blocks, and `--fee` names an amount. The wallet does not take more than 100 times the lowest rate from the node, because a lying node could ask for anything. A payment with a [higher rate](./mempool.md#3-the-order) is mined first.
- **`--gap`** searches further than 20 unused addresses, for the two cases in section 5. Then send the coins to the address that `receive` prints, because every search reaches that one.

The wallet believes its node about the chain. It checks that the first block is its own genesis block, that each block follows the one before and that the transactions match the header, but not the proof of work or the signatures. `submit` works without a wallet file, so it does not know the genesis block.

A lying node cannot change who gets paid, or how much, because every payment is shown and signed as in section 4. It can ask for a fee of up to 100 times the lowest one, which the wallet shows before it signs. It can show a wrong balance, and it can say that a payment failed although it passed it on. "Paid" and "Not paid" are only as true as the node. So a payee who controls its answers can get paid twice, if the user believes a false "Not paid" or pays anew without `--instead-of`. While the node is not running, any program on the computer can answer in its place.

## 8. The saved scan

The commands with a wallet file keep what they have read of the chain in `<wallet>.scan`, so that the next one needs only the new blocks. A command never says anything else because of this file, only sooner. It can be deleted at any time, and a backup does not need it. On our test machine with four cores, the first command on a chain of 3,000 nearly empty blocks took 4.6 seconds, mostly for making keys, and the next one 0.01 seconds.

**Contents.** After the line `pqr-wallet-scan 1` come, in binary:

- the height of the last block that was read and the IDs of the last 100 blocks,
- the locking digests of the keys that were looked for on each branch,
- every output that pays one of these keys, with its height and the height of the block that spends it,
- 32 bytes of SHAKE256 over `PQR-WALLET-SCAN-V1`, the seed, the network byte, the genesis ID and everything before them.

The file holds no secret key, and the last 32 bytes do not reveal the seed. But it shows all addresses and coins of the wallet, so only its owner can read it. Payments that wait for a block are never in it.

**When it is used.** Each case below ends with the same result as a scan from the first block:

| Case | What happens |
| --- | --- |
| The last block is still in the chain | Only later blocks are read. A block's ID depends on every block before it, so these need no check |
| A reorganization, or a node that is behind | The wallet looks for an older block that is still in the chain, forgets what came after it and goes on from there. If all 100 are gone, it reads the whole chain |
| The file is damaged, incomplete, of another version or of another wallet | The last 32 bytes or the first line do not match. The wallet reads the whole chain and replaces the file |
| An old copy of the file | The wallet reads the blocks since then |
| A key is needed that was not looked for | It may own something in old blocks, so the wallet reads the whole chain. To make this rare, it looks for at least 20 more keys on each branch than section 5 asks for. Coins that only these extra keys found are not shown |
| The program or the computer stops while it saves | The new file is complete before it takes the place of the old one |
| The file cannot be written | The command works, and says that the next one will be slow |

The wallet replaces only files that begin like a saved scan. If another wallet's file has this name, it stays, and nothing is saved.

The file also keeps spent coins, about 100 bytes each, because their keys stay used. Each command that finds new blocks writes the whole file anew, which would be too slow for a wallet with very many payments. Keys are not made again while the file is sound. If a computing error made a wrong one, only a scan without the file finds the right one, so delete the file if a coin seems to be missing.
