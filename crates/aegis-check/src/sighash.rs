//! Signature hashes: BIP 143 (SegWit v0) and BIP 341 (Taproot key path).
//!
//! Both are written for every sighash type so the official test vectors can
//! check them in full. The signed-transaction check ([`crate::signed`]) only
//! accepts `SIGHASH_ALL`, and `SIGHASH_DEFAULT` for Taproot.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::bip32::tagged_hash;
use crate::rules::TxOut;
use crate::tx::{sha256d, write_txout, write_var_bytes, Tx};

const NONE: u32 = 2;
const SINGLE: u32 = 3;
const ANYONECANPAY: u32 = 0x80;

fn outpoints(tx: &Tx) -> Vec<u8> {
    let mut b = Vec::with_capacity(36 * tx.inputs.len());
    for i in &tx.inputs {
        b.extend_from_slice(&i.prevout.txid);
        b.extend_from_slice(&i.prevout.vout.to_le_bytes());
    }
    b
}

fn sequences(tx: &Tx) -> Vec<u8> {
    tx.inputs
        .iter()
        .flat_map(|i| i.sequence.to_le_bytes())
        .collect()
}

fn outputs(outs: &[TxOut]) -> Vec<u8> {
    let mut b = Vec::new();
    for o in outs {
        write_txout(&mut b, o);
    }
    b
}

/// The BIP 143 digest for input `index`, spending `amount` with `script_code`.
/// `None` when `index` is out of range.
pub fn bip143(
    tx: &Tx,
    index: usize,
    script_code: &[u8],
    amount: u64,
    hash_type: u32,
) -> Option<[u8; 32]> {
    let input = tx.inputs.get(index)?;
    let base = hash_type & 0x1f;
    let acp = hash_type & ANYONECANPAY != 0;
    let zero = [0u8; 32];
    let hash_prevouts = if acp { zero } else { sha256d(&outpoints(tx)) };
    let hash_sequence = if acp || base == SINGLE || base == NONE {
        zero
    } else {
        sha256d(&sequences(tx))
    };
    let hash_outputs = if base != SINGLE && base != NONE {
        sha256d(&outputs(&tx.outputs))
    } else if base == SINGLE && index < tx.outputs.len() {
        sha256d(&outputs(&tx.outputs[index..index + 1]))
    } else {
        zero
    };
    let mut m = Vec::with_capacity(156 + script_code.len());
    m.extend_from_slice(&tx.version.to_le_bytes());
    m.extend_from_slice(&hash_prevouts);
    m.extend_from_slice(&hash_sequence);
    m.extend_from_slice(&input.prevout.txid);
    m.extend_from_slice(&input.prevout.vout.to_le_bytes());
    write_var_bytes(&mut m, script_code);
    m.extend_from_slice(&amount.to_le_bytes());
    m.extend_from_slice(&input.sequence.to_le_bytes());
    m.extend_from_slice(&hash_outputs);
    m.extend_from_slice(&tx.locktime.to_le_bytes());
    m.extend_from_slice(&hash_type.to_le_bytes());
    Some(sha256d(&m))
}

/// The BIP 143 script code of a P2WPKH output with this 20-byte key hash.
pub fn p2wpkh_script_code(key_hash: &[u8]) -> Vec<u8> {
    let mut s = alloc::vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(key_hash);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The BIP 341 signature message for a key-path spend of input `index`
/// (extension flag 0), starting with the epoch byte 0x00. `spent` holds the
/// output each input spends, in input order. `None` for an invalid hash type,
/// an index out of range, `spent` of the wrong length, or `SIGHASH_SINGLE`
/// without a matching output.
pub fn bip341_message(
    tx: &Tx,
    index: usize,
    spent: &[TxOut],
    hash_type: u8,
    annex: Option<&[u8]>,
) -> Option<Vec<u8>> {
    if !matches!(hash_type, 0x00..=0x03 | 0x81..=0x83) || spent.len() != tx.inputs.len() {
        return None;
    }
    let input = tx.inputs.get(index)?;
    let base = (hash_type & 3) as u32;
    let acp = hash_type & 0x80 != 0;
    let mut m = alloc::vec![0x00, hash_type];
    m.extend_from_slice(&tx.version.to_le_bytes());
    m.extend_from_slice(&tx.locktime.to_le_bytes());
    if !acp {
        m.extend_from_slice(&sha256(&outpoints(tx)));
        let amounts: Vec<u8> = spent.iter().flat_map(|o| o.value.to_le_bytes()).collect();
        m.extend_from_slice(&sha256(&amounts));
        let mut scripts = Vec::new();
        for o in spent {
            write_var_bytes(&mut scripts, &o.script);
        }
        m.extend_from_slice(&sha256(&scripts));
        m.extend_from_slice(&sha256(&sequences(tx)));
    }
    if base != NONE && base != SINGLE {
        m.extend_from_slice(&sha256(&outputs(&tx.outputs)));
    }
    m.push(annex.is_some() as u8);
    if acp {
        m.extend_from_slice(&input.prevout.txid);
        m.extend_from_slice(&input.prevout.vout.to_le_bytes());
        write_txout(&mut m, &spent[index]);
        m.extend_from_slice(&input.sequence.to_le_bytes());
    } else {
        m.extend_from_slice(&(index as u32).to_le_bytes());
    }
    if let Some(a) = annex {
        let mut b = Vec::new();
        write_var_bytes(&mut b, a);
        m.extend_from_slice(&sha256(&b));
    }
    if base == SINGLE {
        let o = tx.outputs.get(index)?;
        m.extend_from_slice(&sha256(&outputs(core::slice::from_ref(o))));
    }
    Some(m)
}

/// The BIP 341 key-path sighash: `TapSighash` tagged hash of [`bip341_message`].
pub fn bip341(
    tx: &Tx,
    index: usize,
    spent: &[TxOut],
    hash_type: u8,
    annex: Option<&[u8]>,
) -> Option<[u8; 32]> {
    bip341_message(tx, index, spent, hash_type, annex).map(|m| tagged_hash(b"TapSighash", &m))
}
