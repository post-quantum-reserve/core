# Which definition enforces each block rule

[`ValidBlockSpec.lean`](../lean/consensus-rules/ConsensusRules/ValidBlockSpec.lean) says which blocks and chains are valid. This table maps every rule in sections 1 to 5 of [wave 2](../rfcs/specs/wave2-tier1-consensus.md) that decides whether a block is valid, or which valid chain is best, to the Lean definition that enforces it (#528).

`validBlock`, `validGenesis`, `validChain` and `bestChain` reach all of these definitions. `BlockExactStmt` and `GenesisExactStmt` prove that nothing else can reject a block.

A new or changed rule in wave 2 needs a row here. [`test_valid_block_coverage.py`](../scripts/test_valid_block_coverage.py) fails if a cell is empty, if a definition does not exist in the files named beside it, or if a wave 2 section has no row.

## Rules

| Section | Rule | Definition | File |
| --- | --- | --- | --- |
| 1 | Work of a block, total work of a chain, none for genesis | `blockWork`, `chainWork` | ChainSpec |
| 1 | The valid chain with the most work wins | `bestChain`, `forkChoiceAllows` | ValidBlockSpec, ChainSpec |
| 2.1 | Header fields, order and widths, `version == 1` | `headerCodec`, `versionOne` | CodecSpec |
| 2.1 | Both header roots match the body, with its transaction count | `Block.rootsMatch`, `txMerkleRoot`, `witnessCommitmentRoot` | CodecSpec |
| 2.1 | The Merkle tree over 1 or more IDs | `domainRoot` | CodecSpec |
| 2.2 | `block_id` | `blockId` | CodecSpec |
| 2.2 | `pow_hash`, from both hash functions | `powHash`, `powOuterOf`, `powContextOf` | CodecSpec |
| 2.3 | The tag and contents of every hashed byte string | `HashInput.tag`, `HashInput.bytes` | CodecSpec |
| 2.4 | The scheme byte is `0x01` or `0x02` | `schemeCodec` | CodecSpec |
| 3.1 | Genesis nonce and `prev_hash` are zero, its ID is the pinned one, both roots match | `validGenesis` | ValidBlockSpec |
| 3.1 | Genesis needs no proof of work | `validGenesis` | ValidBlockSpec |
| 3.1 | Genesis holds one coinbase, of height 0 | `genesisBody` | ValidBlockSpec |
| 3.1 | A height-0 coinbase has no outputs and no witness | `coinbaseOutputsOk`, `witnessCountOk` | CodecSpec |
| 3.1 | Every chain starts at the pinned genesis | `validChain` | ValidBlockSpec |
| 3.1 | Each header names its parent | `headerValid` | ValidBlockSpec |
| 3.2 | Not before the parent, after the median of the last 11 | `timestampValid`, `mtp11` | AsertSpec |
| 3.2 | At most `2^40` | `Timestamp`, `timestampCodec` | CodecSpec |
| 3.3 | `n_bits` is canonical and its target at most `2^252` | `canonicalNBits`, `nBitsCodec` | CodecSpec |
| 3.3 | `n_bits` is the difficulty that the parent sets | `nBitsValid`, `asertNextTarget`, `compress` | AsertSpec |
| 3.3.1 | Every step of the difficulty formula, and its clamp to 1 and `2^252` | `asertNextTarget`, `asertPoly`, `shiftBy`, `clampTarget` | AsertSpec |
| 3.3 | `pow_hash` is at most the target | `powValid` | ChainSpec |
| 4.1 | Output formats and amounts, no zero-value coin | `txOutCodec`, `amountCodec`, `burnAmountCodec` | CodecSpec |
| 4.1 | A burn never becomes a coin | `createdFrom` | SpendSpec |
| 4.2 | Transaction, witness and block formats, with every count limit | `baseTxCodec`, `txWitnessCodec`, `blockCodec` | CodecSpec |
| 4.2 | A coinbase has only `Spendable` outputs | `coinbaseOutputsOk` | CodecSpec |
| 4.2 | No witness for a coinbase, one for each input of a spend | `witnessCountOk` | CodecSpec |
| 4.2 | Nothing follows the block | `Codec.decodeAll` | CodecSpec |
| 4.2 | The first transaction, and no other, is a coinbase, of the height after the tip | `connectBlock`, `runSpends` | SpendSpec |
| 4.2 | Spends run in order, each on the coins that the ones before left | `runSpends`, `resolve`, `removeSpent` | SpendSpec |
| 4.2 | No coin is spent twice, in one transaction or in the block | `spendOk`, `connectBlock`, `blockSpent` | SpendSpec |
| 4.2 | At most one `BurnData` output in a spend | `spendOk`, `burnCount` | SpendSpec |
| 4.2 | An output is named by its position among all outputs | `createdFrom` | SpendSpec |
| 4.2 | No created output replaces an unspent one | `allFresh` | SpendSpec |
| 4.3 | Input and output totals within the supply cap, and no output from nothing | `spendOk`, `totalIn`, `totalOut` | SpendSpec |
| 4.3 | The coinbase claims at most the subsidy and the fees | `connectBlock` | SpendSpec |
| 4.3 | `min_spend_height` | `spendOk` | SpendSpec |
| 4.3 | Relative locks, and 720 blocks for a coinbase output | `ageOk`, `COINBASE_MATURITY` | SpendSpec |
| 4.4 | The key and scheme match the coin | `authorized`, `singleSigLockingDigest` | SpendSpec, CodecSpec |
| 4.4 | The signature verifies on the 228-byte message for this network | `authorized`, `inputMessage`, `sighashCodec` | SpendSpec, CodecSpec |
| 4.4 | Only `SingleSig`, and zero branch and form bytes | `inputWitnessCodec`, `sighashCodec` | CodecSpec |
| 4.4.1 | The five digests inside the message | `spendDigests`, `digestInputs` | CodecSpec |
| 4.5 | Block weight at most 2,097,152, coinbase included | `weightValid`, `blockWeight`, `txWeight` | WeightSpec |
| 4.5 | The weight is of the encoded bytes and of the actual schemes | `txMeasure`, `weightScheme` | ValidBlockSpec |
| 5 | Subsidy and scheduled supply | `subsidyAtHeight`, `scheduledSupplyAfter` | EmissionSpec |

## Parts that are not block rules

These parts of wave 2 decide nothing about whether a block is valid.

| Section | Part | Why it has no definition above |
| --- | --- | --- |
| 1 | The choice between chains of equal work | Node policy. `bestChain` allows each of them |
| 1 | Which hash functions are used | A choice of primitive. `SHA3-256` is `Env.hash` and `BLAKE3` is `Network.blake3`, and `powHash` is the only definition that uses `BLAKE3` |
| 1 | The HBM plane and reserved hash tags | Outside consensus |
| 2.2 | Peer inventory and light-client linkage | Uses of `block_id`, not rules |
| 2.4 | The editions of the outside standards, and the parameter set behind each scheme byte | Choices of primitives. `Env.verify` receives the scheme |
| 3.4 | The timestamp a miner puts in a template | Miner advice. `TemplateTimestampValidStmt` proves that it passes |
| 3.4 | Which invalid results a node may remember | Node behaviour. Both kinds are invalid here |
| 3.4 | Blocks more than 900 seconds ahead of the local clock | They wait, and become valid later |
| 4.5 | The final `extra_sig_weight` values | Open (#65, #85). `Network.extraSigWeight` is a parameter, and the theorems hold for any value |
| 4.5 | The weight of a genesis block | Not checked, because it cannot fail: one coinbase without outputs makes a block of at most 257 bytes |
| 5 | Milestones, plateaus and how Rust widens integers | Consequences of the formula, proved in `EmissionProofs.lean`, and advice on the code |
