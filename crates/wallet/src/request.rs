//! Signing requests (`docs/wallet-format.md` §4): an unsigned transaction with everything that a
//! signer without a network connection needs.
//!
//! A signer trusts nothing in the request. It computes each digest, the total and the fee itself.
//! The amounts and locking digests of the spent outputs are part of what it signs, so a false one
//! makes the signature invalid on the chain instead of hiding a fee.

use crate::file::Wallet;
use crate::keys::{Branch, Key, KeyPath};
use crate::tagged_sha3;
use crate::text::Address;
use core_types::codec::{
    BaseTx, BoundedVec, CodecError, InputWitness, Reader, SighashPreimage, Spend, SpendDigests,
    Spendable, Transaction, TxOut, Wire, MAX_SUPPLY_ATOMS, MAX_TX_INPUTS, MAX_TX_OUTPUTS,
};
use core_types::Hash32;
use std::collections::HashSet;
use std::fmt;

const MAGIC: [u8; 8] = *b"PQRSIGN1";

/// The highest index at which a signer calls an output change (`docs/wallet-format.md` §4). It does
/// not know which indexes the wallet has used, and a restore must be able to try all up to here.
pub const MAX_CHANGE_INDEX: u32 = 9_999;

/// The output that an input spends, and which of the wallet's keys owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub spent: Spendable,
    pub path: KeyPath,
}

impl Wire for Source {
    fn write(&self, out: &mut Vec<u8>) {
        self.spent.write(out);
        self.path.write(out);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Source {
            spent: Wire::read(r)?,
            path: Wire::read(r)?,
        })
    }
}

/// A claim that output `vout` goes back to the wallet's own key at `path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeClaim {
    pub vout: u32,
    pub path: KeyPath,
}

impl Wire for ChangeClaim {
    fn write(&self, out: &mut Vec<u8>) {
        self.vout.write(out);
        self.path.write(out);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(ChangeClaim {
            vout: Wire::read(r)?,
            path: Wire::read(r)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningRequest {
    pub genesis_id: Hash32,
    pub spend: Spend,
    /// One for each input, in the same order.
    pub sources: BoundedVec<Source, 1, MAX_TX_INPUTS>,
    pub change: BoundedVec<ChangeClaim, 0, MAX_TX_OUTPUTS>,
}

impl Wire for SigningRequest {
    fn write(&self, out: &mut Vec<u8>) {
        MAGIC.write(out);
        self.genesis_id.write(out);
        BaseTx::Spend(self.spend.clone()).write(out);
        self.sources.write(out);
        self.change.write(out);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        if <[u8; 8]>::read(r)? != MAGIC {
            return Err(CodecError::UnknownTag);
        }
        let genesis_id = Wire::read(r)?;
        let BaseTx::Spend(spend) = BaseTx::read(r)? else {
            return Err(CodecError::UnknownTag);
        };
        Ok(SigningRequest {
            genesis_id,
            spend,
            sources: Wire::read(r)?,
            change: Wire::read(r)?,
        })
    }
}

/// Why a request is not signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    WrongChain,
    /// Not one source for each input.
    SourceCount,
    /// Two inputs spend the same output.
    DuplicateInput,
    /// The inputs or the outputs add up to more than all coins.
    AboveSupply,
    OutputsExceedInputs,
    /// A transaction may have one burn at most (#426).
    SeveralBurns,
    /// The wallet's key for this input does not own the output that it spends.
    NotOurInput(usize),
    /// A new signature failed a check, so this computer cannot be trusted to sign.
    SigningFault,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::WrongChain => f.write_str("the request is for another chain than the wallet"),
            Refusal::SourceCount => f.write_str("the request must describe every input once"),
            Refusal::DuplicateInput => f.write_str("two inputs spend the same coin"),
            Refusal::AboveSupply => f.write_str("the amounts add up to more than all coins"),
            Refusal::OutputsExceedInputs => f.write_str("it pays more than its inputs hold"),
            Refusal::SeveralBurns => f.write_str("it has more than one burn output"),
            Refusal::NotOurInput(i) => write!(f, "this wallet's key does not own input {i}"),
            Refusal::SigningFault => {
                f.write_str("a signature came out wrong, so this computer may be faulty")
            }
        }
    }
}

impl std::error::Error for Refusal {}

/// What one output does, as the signer found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Pays {
        to: Address,
        atoms: u64,
    },
    /// The wallet derived this output's key itself, so it can spend it again.
    Change {
        path: KeyPath,
        atoms: u64,
    },
    Burns {
        atoms: u64,
        payload: Vec<u8>,
    },
}

/// A request that passed every check. This is the only way to sign one, so that whoever signs has
/// the summary to show.
pub struct Reviewed {
    spend: Spend,
    keys: Vec<Key>,
    preimage: SighashPreimage,
    outcomes: Vec<Outcome>,
}

impl SigningRequest {
    /// Checks the request against the wallet, without signing anything.
    pub fn review(&self, wallet: &Wallet) -> Result<Reviewed, Refusal> {
        if self.genesis_id != wallet.genesis_id {
            return Err(Refusal::WrongChain);
        }
        let inputs = self.spend.inputs.as_slice();
        let sources = self.sources.as_slice();
        if sources.len() != inputs.len() {
            return Err(Refusal::SourceCount);
        }
        let mut seen = HashSet::new();
        if !inputs.iter().all(|input| seen.insert(input.prevout)) {
            return Err(Refusal::DuplicateInput);
        }

        let outputs = self.spend.outputs.as_slice();
        let burns = |o: &&TxOut| matches!(o, TxOut::BurnData(_));
        if outputs.iter().filter(burns).count() > 1 {
            return Err(Refusal::SeveralBurns);
        }
        let total_in = checked_total(sources.iter().map(|s| s.spent.amount.get()))?;
        let total_out = checked_total(outputs.iter().map(|output| match output {
            TxOut::Spendable(o) => o.amount.get(),
            TxOut::BurnData(b) => b.amount.get(),
        }))?;
        let fee = total_in
            .checked_sub(total_out)
            .ok_or(Refusal::OutputsExceedInputs)?;

        let mut keys = Vec::with_capacity(sources.len());
        for (i, source) in sources.iter().enumerate() {
            let key = wallet.key(&source.path);
            if key.locking_digest() != source.spent.locking_digest {
                return Err(Refusal::NotOurInput(i));
            }
            keys.push(key);
        }

        let outcomes = (0u32..)
            .zip(outputs)
            .map(|(vout, output)| self.outcome(wallet, vout, output))
            .collect();
        let spent: Vec<_> = sources.iter().map(|s| s.spent).collect();
        let digests = SpendDigests::compute(&tagged_sha3, &self.spend, &spent)
            .map_err(|_| Refusal::SourceCount)?;
        Ok(Reviewed {
            preimage: SighashPreimage {
                genesis_id: self.genesis_id,
                min_spend_height: self.spend.min_spend_height,
                digests,
                total_input_atoms: total_in,
                fee_atoms: fee,
                input_index: 0,
                scheme: sources[0].path.scheme,
            },
            spend: self.spend.clone(),
            keys,
            outcomes,
        })
    }

    /// An output counts as change only if the request names a key on the change branch, its index
    /// is not above [`MAX_CHANGE_INDEX`], and the wallet derives the output's locking digest from
    /// it. Otherwise it is a payment to somebody.
    fn outcome(&self, wallet: &Wallet, vout: u32, output: &TxOut) -> Outcome {
        let output = match output {
            TxOut::Spendable(output) => output,
            TxOut::BurnData(burn) => {
                return Outcome::Burns {
                    atoms: burn.amount.get(),
                    payload: burn.payload.as_slice().to_vec(),
                }
            }
        };
        let atoms = output.amount.get();
        // Only the first claim for an output counts, because each check derives a key.
        let mut claims = self.change.as_slice().iter();
        let own = claims.find(|claim| claim.vout == vout).filter(|claim| {
            claim.path.branch == Branch::Change
                && claim.path.index <= MAX_CHANGE_INDEX
                && wallet.key(&claim.path).locking_digest() == output.locking_digest
        });
        match own {
            Some(claim) => Outcome::Change {
                path: claim.path,
                atoms,
            },
            None => Outcome::Pays {
                to: Address {
                    network: wallet.network,
                    locking_digest: output.locking_digest,
                },
                atoms,
            },
        }
    }
}

fn checked_total(amounts: impl Iterator<Item = u64>) -> Result<u64, Refusal> {
    let mut total = 0u64;
    for amount in amounts {
        total = total
            .checked_add(amount)
            .filter(|&total| total <= MAX_SUPPLY_ATOMS)
            .ok_or(Refusal::AboveSupply)?;
    }
    Ok(total)
}

impl Reviewed {
    pub fn outcomes(&self) -> &[Outcome] {
        &self.outcomes
    }

    pub fn total_input_atoms(&self) -> u64 {
        self.preimage.total_input_atoms
    }

    pub fn fee_atoms(&self) -> u64 {
        self.preimage.fee_atoms
    }

    /// What the wallet has less afterwards: the inputs without the change. This covers payments,
    /// burns and the fee.
    pub fn leaving_atoms(&self) -> u64 {
        let change = self.outcomes.iter().map(|outcome| match outcome {
            Outcome::Change { atoms, .. } => *atoms,
            Outcome::Pays { .. } | Outcome::Burns { .. } => 0,
        });
        // The outputs together are not above the inputs.
        self.total_input_atoms() - change.sum::<u64>()
    }

    pub fn spend(&self) -> &Spend {
        &self.spend
    }

    /// Signs every input. Each signature takes about 4.4 million hashes, so the inputs are
    /// shared out over the processor's cores.
    pub fn sign(self) -> Result<Transaction, Refusal> {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let per_thread = self.keys.len().div_ceil(cores);
        let indexed: Vec<(u32, &Key)> = (0u32..).zip(&self.keys).collect();
        let preimage = &self.preimage;
        let witnesses = std::thread::scope(|scope| {
            let threads: Vec<_> = indexed
                .chunks(per_thread)
                .map(|chunk| {
                    scope.spawn(move || -> Option<Vec<InputWitness>> {
                        chunk
                            .iter()
                            .map(|&(i, key)| witness(preimage, i, key))
                            .collect()
                    })
                })
                .collect();
            // A thread that panicked counts as a fault too.
            let done = threads
                .into_iter()
                .map(|thread| thread.join().ok().flatten());
            done.collect::<Option<Vec<_>>>()
        });
        let witnesses = witnesses.ok_or(Refusal::SigningFault)?.concat();
        BoundedVec::new(witnesses)
            .and_then(|witness| Transaction::new(BaseTx::Spend(self.spend), witness))
            .map_err(|_| Refusal::SourceCount)
    }
}

fn witness(preimage: &SighashPreimage, input_index: u32, key: &Key) -> Option<InputWitness> {
    let message = SighashPreimage {
        input_index,
        scheme: key.scheme(),
        ..*preimage
    }
    .message(&tagged_sha3);
    Some(InputWitness {
        scheme: key.scheme(),
        pubkey: key.public(),
        signature: key.sign(&message)?,
    })
}
