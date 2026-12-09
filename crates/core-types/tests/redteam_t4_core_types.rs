#[cfg(debug_assertions)]
use std::panic::catch_unwind;

use core_types::merkle::{test_mix_hash, verify_merkle_proof, Direction, ProofStep};
#[cfg(not(debug_assertions))]
use core_types::mersenne31::{add, mul, P_U64};
use core_types::mersenne31::{inv, neg, sub, P};

#[test]
fn merkle_verify_accepts_internal_node_and_empty_proof_forgery() {
    let (l0, l1, l2, l3) = (10u64, 20u64, 30u64, 40u64);
    let n01 = test_mix_hash(l0, l1);
    let n23 = test_mix_hash(l2, l3);
    let root = test_mix_hash(n01, n23);

    // 1. Legitimate depth-2 leaf proof passes.
    let leaf_proof = [
        ProofStep { dir: Direction::Left, sibling: l1 },
        ProofStep { dir: Direction::Left, sibling: n23 },
    ];
    assert!(verify_merkle_proof(test_mix_hash, l0, &leaf_proof, root));

    // 2. Internal-node second-preimage forgery: an attacker presents intermediate node `n01`
    //    as if it were a leaf with a 1-step proof `[n23]` and passes verification.
    assert_ne!(n01, l0);
    assert_ne!(n01, l1);
    assert_ne!(n01, l2);
    assert_ne!(n01, l3);
    assert!(
        verify_merkle_proof(
            test_mix_hash,
            n01,
            &[ProofStep { dir: Direction::Left, sibling: n23 }],
            root
        ),
        "internal node must currently pass without leaf/node domain separation"
    );

    // 3. Empty-proof forgery: any `root` passes as its own leaf with `&[]`.
    assert!(
        verify_merkle_proof(test_mix_hash, root, &[], root),
        "empty proof treats commitment root itself as a valid leaf"
    );
}

#[test]
fn mersenne31_noncanonical_inputs_panic_in_debug_and_corrupt_silently_in_release() {
    #[cfg(debug_assertions)]
    {
        assert!(
            catch_unwind(|| inv(P)).is_err(),
            "debug build panics on inv(P) instead of returning None or reducing"
        );
        assert!(
            catch_unwind(|| neg(u32::MAX)).is_err(),
            "debug build panics on neg(u32::MAX) subtraction underflow"
        );
        assert!(
            catch_unwind(|| sub(0, u32::MAX)).is_err(),
            "debug build panics on sub(0, u32::MAX)"
        );
    }

    #[cfg(not(debug_assertions))]
    {
        // In release builds (`debug_assert!` stripped):
        // 1. P == 0 (mod P), yet inv(P) returns Some(0) where P * 0 == 0 != 1.
        assert_eq!(inv(P), Some(0));
        assert_eq!(mul(P, 0), 0);

        // 2. add(u32::MAX, u32::MAX) truncates (s - P) via `as u32`, returning P (== 0 mod P)
        //    instead of ((2 * u32::MAX as u64) % P_U64) == 2.
        let expected_sum = (((u32::MAX as u64) + (u32::MAX as u64)) % P_U64) as u32;
        assert_eq!(expected_sum, 2);
        let corrupt_sum = add(u32::MAX, u32::MAX);
        assert_eq!(corrupt_sum, P);
        assert_ne!(corrupt_sum, expected_sum);

        // 3. neg(u32::MAX) underflows to non-canonical 2^31 >= P (expected -2 mod P == P - 2).
        let bad_neg = neg(u32::MAX);
        assert_eq!(bad_neg, 1u32 << 31);
        assert!(bad_neg >= P);

        // 4. sub(0, u32::MAX) also returns non-canonical 2^31 >= P.
        let bad_sub = sub(0, u32::MAX);
        assert_eq!(bad_sub, 1u32 << 31);
        assert!(bad_sub >= P);
    }
}
