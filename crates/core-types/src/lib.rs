//! Architecture-neutral primitive types and formally verified monetary reference functions.
//!
//! Differential test vectors in `vectors/verified_vectors.json` are generated directly from
//! `lean/monetary-invariants` (`lake exe export-vectors`) and verified in CI.
#![forbid(unsafe_code)]

pub mod asert;
pub mod chainwork;
pub mod emission;
pub mod merkle;
pub mod mersenne31;
pub mod timestamps;
pub mod u256;
pub mod weight;

/// 32-byte cryptographic digest.
pub type Hash32 = [u8; 32];

/// Monotonic block height.
pub type BlockHeight = u64;

/// Atomic base-unit monetary amount.
pub type Amount = u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    SupplyCapExceeded,
    ConservationViolation,
    DoubleSpendDetected,
    InvalidProof,
    InvalidSignature,
    ArithmeticOverflow,
}

/// Checked value-conservation helper (`sum(outputs) == sum(inputs) + subsidy`).
///
/// Status: Rust-only prototype (mirrors `MonetarySpec.lean::ValidValueTransition`, but has no
/// Lean ↔ Rust differential vectors in CI yet; see `ARCHITECTURE.md` §8).
pub fn verify_value_conservation(
    inputs: &[Amount],
    subsidy: Amount,
    outputs: &[Amount],
) -> Result<Amount, ProtocolError> {
    let mut input_total: Amount = 0;
    for &amt in inputs {
        input_total = input_total
            .checked_add(amt)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
    }
    let expected_total = input_total
        .checked_add(subsidy)
        .ok_or(ProtocolError::ArithmeticOverflow)?;

    let mut output_total: Amount = 0;
    for &amt in outputs {
        output_total = output_total
            .checked_add(amt)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
    }

    if output_total != expected_total {
        return Err(ProtocolError::ConservationViolation);
    }
    Ok(output_total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emission::{
        block_subsidy, cumulative_block_supply, cumulative_epoch_supply, HALVING_INTERVAL,
        INITIAL_SUBSIDY, MAX_SUPPLY_CAP, TERMINAL_HALVING_EPOCH,
    };
    use crate::merkle::{test_mix_hash, verify_merkle_proof, Direction, ProofStep};

    fn extract_u64_field(line: &str, key: &str) -> u64 {
        let needle = format!("\"{key}\": ");
        let start = line
            .find(&needle)
            .unwrap_or_else(|| panic!("missing key {key} in line: {line}"))
            + needle.len();
        let rest = &line[start..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end]
            .parse::<u64>()
            .unwrap_or_else(|e| panic!("failed parsing {key} in {line}: {e}"))
    }

    fn extract_proof_steps(line: &str) -> Vec<ProofStep> {
        let needle = "\"proof\": [";
        let start = line.find(needle).expect("missing proof array") + needle.len();
        let end = line[start..].find(']').expect("missing closing ]") + start;
        let body = &line[start..end];
        let mut steps = Vec::new();
        for chunk in body.split("},") {
            let dir = if chunk.contains("\"dir\": \"left\"") {
                Direction::Left
            } else if chunk.contains("\"dir\": \"right\"") {
                Direction::Right
            } else {
                panic!("invalid direction in chunk: {chunk}");
            };
            let sibling = extract_u64_field(chunk, "sibling");
            steps.push(ProofStep { dir, sibling });
        }
        steps
    }

    #[test]
    fn value_conservation_accepts_balanced_transition() {
        assert_eq!(verify_value_conservation(&[100, 50], 25, &[120, 55]), Ok(175));
    }

    #[test]
    fn value_conservation_rejects_inflation() {
        assert_eq!(
            verify_value_conservation(&[100], 10, &[111]),
            Err(ProtocolError::ConservationViolation)
        );
    }

    #[test]
    fn value_conservation_rejects_overflow() {
        assert_eq!(
            verify_value_conservation(&[u64::MAX], 1, &[0]),
            Err(ProtocolError::ArithmeticOverflow)
        );
    }

    #[test]
    fn rust_matches_lean4_verified_emission_and_merkle_vectors() {
        let raw = include_str!("../../../vectors/verified_vectors.json");

        let mut emission_checked = 0usize;
        let mut merkle_checked = 0usize;

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("\"halving_interval\":") {
                assert_eq!(extract_u64_field(trimmed, "halving_interval"), HALVING_INTERVAL);
            } else if trimmed.starts_with("\"initial_subsidy\":") {
                assert_eq!(extract_u64_field(trimmed, "initial_subsidy"), INITIAL_SUBSIDY);
            } else if trimmed.starts_with("\"max_supply_cap\":") {
                assert_eq!(extract_u64_field(trimmed, "max_supply_cap"), MAX_SUPPLY_CAP);
            } else if trimmed.starts_with("\"asymptotic_total_supply\":") {
                let expected = extract_u64_field(trimmed, "asymptotic_total_supply");
                let actual = cumulative_epoch_supply(TERMINAL_HALVING_EPOCH);
                assert_eq!(actual, expected);
                assert!(actual <= MAX_SUPPLY_CAP);
            } else if trimmed.starts_with("{\"height\":") {
                let height = extract_u64_field(trimmed, "height");
                let expected_subsidy = extract_u64_field(trimmed, "block_subsidy");
                let expected_supply = extract_u64_field(trimmed, "cumulative_supply");

                assert_eq!(block_subsidy(height), expected_subsidy, "subsidy mismatch at height {height}");
                assert_eq!(
                    cumulative_block_supply(height),
                    expected_supply,
                    "cumulative supply mismatch at height {height}"
                );
                assert!(expected_supply <= MAX_SUPPLY_CAP);
                emission_checked += 1;
            } else if trimmed.starts_with("{\"label\":") {
                let leaf = extract_u64_field(trimmed, "leaf");
                let root = extract_u64_field(trimmed, "root");
                let proof = extract_proof_steps(trimmed);

                assert!(
                    verify_merkle_proof(test_mix_hash, leaf, &proof, root),
                    "valid Lean 4 Merkle proof rejected for line: {trimmed}"
                );
                // Tampered leaf must fail verification.
                assert!(
                    !verify_merkle_proof(test_mix_hash, leaf.wrapping_add(1), &proof, root),
                    "tampered leaf unexpectedly verified for line: {trimmed}"
                );
                merkle_checked += 1;
            }
        }

        assert_eq!(emission_checked, 11, "expected 11 Lean-verified emission vectors");
        assert_eq!(merkle_checked, 4, "expected 4 Lean-verified Merkle vectors");
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    fn value_conservation_exact_bounded() {
        let inputs: [Amount; 8] = kani::any();
        let outputs: [Amount; 8] = kani::any();
        let n_in: usize = kani::any();
        let n_out: usize = kani::any();
        kani::assume(n_in <= 8 && n_out <= 8);
        let subsidy: Amount = kani::any();
        let sum_in: u128 = inputs[..n_in].iter().map(|&a| a as u128).sum();
        let sum_out: u128 = outputs[..n_out].iter().map(|&a| a as u128).sum();
        let result = verify_value_conservation(&inputs[..n_in], subsidy, &outputs[..n_out]);
        if sum_in + subsidy as u128 == sum_out && sum_out <= u64::MAX as u128 {
            assert_eq!(result, Ok(sum_out as u64));
        } else {
            assert!(result.is_err());
        }
    }
}
