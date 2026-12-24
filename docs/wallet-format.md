# Wallet formats for Testnet v0

- **Status:** Draft for Testnet v0 ([#96](https://github.com/post-quantum-reserve/core/issues/96), [#162](https://github.com/post-quantum-reserve/core/issues/162), item T6 of the [testnet work list](./roadmap.md#testnet-work-list)). Pre-launch: no coin exists yet.
- **Scope:** how a wallet makes keys from one seed, writes addresses and seeds as text, and passes a transaction to a signer. None of this is a consensus rule. Coins stay valid whatever wallet format their owner uses.
- **Code:** [`crates/wallet`](../crates/wallet) (Rust, program `pqr-wallet`) and [`wallet_reference.py`](../crates/wallet/scripts/wallet_reference.py) (Python). The two share no code. The Python program writes [test vectors](../crates/wallet/tests/fixtures/wallet_vectors.txt). CI checks that the file is what the Python program writes, and that the Rust wallet gives the same keys, addresses, recovery texts and signed transaction.

Integers are little-endian. `‖` joins bytes. The transaction encoding, the domain tags and the signed message come from [wave 2](../rfcs/specs/wave2-tier1-consensus.md) §§2 to 4.

## 1. Choices that can still change

| Choice | Now | Why |
| --- | --- | --- |
| Default signature scheme | `SLH-DSA-SHAKE-128s` | Every address already depends on Keccak, so such a coin depends on one hash family instead of two. The price is speed: on a computer with SHA-256 instructions, `SLH-DSA-SHA2-128s` was about 7 times faster. The testnet should measure signing times on phones and small computers before Mainnet wallets settle this |
| Prefixes `tpqr` and `rpqr` | Test networks only | Mainnet's prefix is chosen with the coin's final name |
| Salt in each address | None | Undecided, see section 3 |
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

A **salt** would let one key stand behind several addresses that nobody can link. It would come with a new coin type, whose locking digest covers the salt. An address would still be a 32-byte digest, so this format would not change, and a wallet could take the salt from bytes 48 onwards of the same `SHAKE256` output, so existing seeds would still recover everything.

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

The recovery text and the genesis ID are enough to find every coin.

A program that restores a wallet searches the chain for the keys of both schemes on both branches. It starts with the indexes 0 to 19 of each and always keeps 20 unused indexes after the last used one. "Used" means that an output with its locking digest was ever on the chain, spent or not. A wallet therefore never gives out an address with 20 or more unused ones before it.

One case is not covered. If a reorganization removes the blocks that used 20 addresses in a row, those count as unused again, and coins on later addresses are out of reach. This can happen to a miner who takes a new address for each block, because mining rewards of a removed block do not come back. The coins are not lost: a search with a larger number than 20 finds them.

Making 80 keys took about 8 seconds on one core of our cloud test machine.

If a wallet broke this rule, a full search still finds every coin that a signer called change. It tries the indexes 0 to 9,999 on the change branch for both schemes, which would take about half an hour at that speed. A wallet that has used them all needs a new seed.

The search is in [`scan.rs`](../crates/wallet/src/scan.rs). It keeps nothing between two runs, so using a wallet and restoring it are the same. No program uses it yet, because that needs the node's interface for wallets. Until then `pqr-wallet address` prints any index it is asked for.

## 6. Payments

A wallet that knows its coins builds a signing request like this ([`pay.rs`](../crates/wallet/src/pay.rs)):

- **Coins.** The largest first, because each input needs a signature of 7,856 bytes, and at most 33. A larger payment would not fit into the 262,144 bytes that nodes pass on to each other ([OPEN-6](./p2p-wire.md)). A mined coin waits for 720 blocks. The rest goes to the first unused change key.
- **Order of outputs.** Sorted by locking digest, so that the order does not show which one is the change.
- **`min_spend_height`** is the height of the next block. If a payment could also go into an earlier block, a miner could gain by replacing the tip to take its fee.
