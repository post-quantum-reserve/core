//! One-dimensional block weight (#65, `rfcs/specs/wave2-tier1-consensus.md` §4.5,
//! `lean/consensus-rules/ConsensusRules/WeightSpec.lean`).
//!
//! ```text
//! tx_weight    = wire_bytes(tx) + Σ extra_sig_weight(in.scheme_id) + 471 × count_spendable(tx)
//! block_weight = 144 + wire_bytes(compactSize(tx_count)) + Σ tx_weight(txs[i]) ≤ 2,097,152
//! ```
//!
//! The coinbase counts, and no byte is discounted. The caller supplies the length of each
//! transaction's canonical encoding; this module does not serialize or check framing.
//!
//! The functions return `None` when a sum does not fit in `u64`. The exact value is then above
//! [`W_MAX`], so [`block_weight_valid`] rejects the block, as the unbounded Lean model does.
//!
//! Status: admitted under `ARCHITECTURE.md` section 8(a) (`lean/consensus-registry.yaml`).
//! `WeightSpec.lean` specifies a Lean model of these functions; CI compares the two on test vectors.

/// `W_MAX = B_MAX`: the largest block weight, 2 MiB.
pub const W_MAX: u64 = 2_097_152;

/// Weight added for each new `Spendable` output, so a 41-byte output costs 512.
pub const S_OUT_WEIGHT: u64 = 471;

/// Length of the block header.
pub const HEADER_BYTES: u64 = 144;

/// The signature schemes that wire decode accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchemeId {
    /// `0x01`, `SLH-DSA-SHA2-128s`.
    SlhDsaSha2_128s,
    /// `0x02`, `SLH-DSA-SHAKE-128s`.
    SlhDsaShake128s,
}

/// `extra_sig_weight`: the weight added for each input, by signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraSigWeight {
    /// Added for a `0x01` input.
    pub sha2_128s: u64,
    /// Added for a `0x02` input.
    pub shake_128s: u64,
}

impl ExtraSigWeight {
    /// The Testnet v0 profile. Mainnet values are open until the #65 / #85 benchmark.
    pub const TESTNET_V0: ExtraSigWeight = ExtraSigWeight {
        sha2_128s: 0,
        shake_128s: 0,
    };

    /// The weight added for one input signed under `scheme`.
    pub fn get(&self, scheme: SchemeId) -> u64 {
        match scheme {
            SchemeId::SlhDsaSha2_128s => self.sha2_128s,
            SchemeId::SlhDsaShake128s => self.shake_128s,
        }
    }
}

/// What the weight rule reads from one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxMeasure {
    /// Length of the serialized transaction, witness included.
    pub wire_bytes: u64,
    /// One `scheme_id` for each signature check, so empty for a coinbase. In Testnet v0 every
    /// input has exactly one check. A template with several signatures in one input would need
    /// one entry for each of them.
    pub schemes: Vec<SchemeId>,
    /// Number of `Spendable` outputs. `BurnData` outputs do not count.
    pub spendables: u64,
}

/// Length of the canonical `compactSize(n)`.
pub fn compact_size_bytes(n: u64) -> u64 {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// `tx_weight(tx)`, or `None` if it does not fit in `u64`.
pub fn tx_weight(extra: &ExtraSigWeight, tx: &TxMeasure) -> Option<u64> {
    let outputs = S_OUT_WEIGHT.checked_mul(tx.spendables)?;
    tx.schemes
        .iter()
        .try_fold(tx.wire_bytes.checked_add(outputs)?, |sum, &scheme| {
            sum.checked_add(extra.get(scheme))
        })
}

/// Header and `compactSize(tx_count)`, which weigh their own length.
fn framing_bytes(txs: &[TxMeasure]) -> Option<u64> {
    let tx_count = u64::try_from(txs.len()).ok()?;
    Some(HEADER_BYTES + compact_size_bytes(tx_count))
}

/// `wire_bytes(block)`, or `None` if it does not fit in `u64`.
pub fn block_wire_bytes(txs: &[TxMeasure]) -> Option<u64> {
    txs.iter().try_fold(framing_bytes(txs)?, |sum, tx| {
        sum.checked_add(tx.wire_bytes)
    })
}

/// `block_weight(block)` over every transaction including the coinbase `txs[0]`, or `None` if it
/// does not fit in `u64`.
pub fn block_weight(extra: &ExtraSigWeight, txs: &[TxMeasure]) -> Option<u64> {
    txs.iter().try_fold(framing_bytes(txs)?, |sum, tx| {
        sum.checked_add(tx_weight(extra, tx)?)
    })
}

/// The consensus check `block_weight(block) <= W_MAX`.
pub fn block_weight_valid(extra: &ExtraSigWeight, txs: &[TxMeasure]) -> bool {
    block_weight(extra, txs).is_some_and(|weight| weight <= W_MAX)
}

/// Expected values are worked by hand from spec §4.5.
#[cfg(test)]
mod tests {
    use super::*;

    const V0: ExtraSigWeight = ExtraSigWeight::TESTNET_V0;

    fn tx(wire_bytes: u64, spendables: u64) -> TxMeasure {
        TxMeasure {
            wire_bytes,
            schemes: vec![SchemeId::SlhDsaSha2_128s],
            spendables,
        }
    }

    #[test]
    fn testnet_v0_has_no_signature_surcharge() {
        assert_eq!(V0.get(SchemeId::SlhDsaSha2_128s), 0);
        assert_eq!(V0.get(SchemeId::SlhDsaShake128s), 0);
    }

    #[test]
    fn one_input_payment_weights() {
        // ARCHITECTURE.md §4.3: 7,987 + 471 and 8,028 + 2 × 471.
        assert_eq!(tx_weight(&V0, &tx(7_987, 1)), Some(8_458));
        assert_eq!(tx_weight(&V0, &tx(8_028, 2)), Some(8_970));
    }

    #[test]
    fn limit_is_inclusive() {
        // 144 + 1 framing bytes leave 2,097,007 for the transactions.
        assert!(block_weight_valid(&V0, &[tx(2_097_006, 0)]));
        assert!(block_weight_valid(&V0, &[tx(2_097_007, 0)]));
        assert!(!block_weight_valid(&V0, &[tx(2_097_008, 0)]));
    }

    #[test]
    fn sums_beyond_u64_are_rejected_not_wrapped() {
        // Each block would wrap to a small weight.
        let max = ExtraSigWeight {
            sha2_128s: u64::MAX,
            shake_128s: 0,
        };
        let cases = [
            (V0, vec![tx(u64::MAX, 0)]),
            (V0, vec![tx(u64::MAX, 1)]),
            (V0, vec![tx(1 << 63, 0), tx(1 << 63, 0)]),
            (V0, vec![tx(0, u64::MAX / S_OUT_WEIGHT + 1)]),
            (max, vec![tx(1, 0)]),
        ];
        for (extra, txs) in cases {
            assert_eq!(block_weight(&extra, &txs), None, "{txs:?}");
            assert!(!block_weight_valid(&extra, &txs), "{txs:?}");
        }
        assert_eq!(block_wire_bytes(&[tx(u64::MAX, 0)]), None);
    }
}
