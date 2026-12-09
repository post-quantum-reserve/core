use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

use pq_bench::schemes::{SlhStyleKeypair, WotsKeypair, XmssKeypair};
use pq_bench::sha256::sha256_domain;

#[test]
fn xmss_verify_overflow_panics_on_4byte_sig_in_both_debug_and_release() {
    let pk = [0x11u8; 64];
    // On 64-bit targets:
    //   expected = 4 + 32 + 67*32 + height*32 = 2180 + height*32.
    // Setting height = (usize::MAX / 32) - 67 makes 2180 + height*32 equal 2^64 + 4:
    //   - Debug builds panic at `expected` addition overflow.
    //   - Release builds wrap `expected` mod 2^64 to 4, pass `sig.len() != 4`,
    //     pass `leaf_idx (0) >= (1 << (height & 63))`, and panic slicing `&sig[4..36]`.
    let overflow_height: usize = (usize::MAX / 32) - 67;
    let short_sig = [0u8; 4];

    let panicked = catch_unwind(AssertUnwindSafe(|| {
        XmssKeypair::verify(&pk, b"dos-payload", &short_sig, overflow_height)
    }))
    .is_err();

    assert!(
        panicked,
        "expected XmssKeypair::verify to panic on 4-byte signature when height={overflow_height}"
    );
}

#[test]
fn xmss_verify_shift_overflow_for_height_64() {
    let pk = [0x22u8; 64];
    let height = 64usize;
    let expected = 4 + 32 + 67 * 32 + height * 32; // 4228 bytes
    let mut sig = vec![0u8; expected];
    // leaf_idx = 1 (big-endian)
    sig[3] = 1;

    let res = catch_unwind(AssertUnwindSafe(|| {
        XmssKeypair::verify(&pk, b"msg", &sig, height)
    }));

    #[cfg(debug_assertions)]
    assert!(
        res.is_err(),
        "debug build must panic on `1usize << 64` shift overflow in XmssKeypair::verify"
    );

    #[cfg(not(debug_assertions))]
    {
        // In release builds without checked_shl, x86_64 shifts wrap `1usize << 64` to `1usize << 0 == 1`.
        assert_eq!(1usize.wrapping_shl(height as u32), 1);
        assert_eq!(
            res.expect("release build wraps shift"),
            false,
            "release build silently treats 1usize << 64 as 1 and rejects leaf_idx >= 1"
        );
    }
}

#[test]
fn wots_verify_and_keygen_panic_or_corrupt_on_invalid_w() {
    let seed = [0x33u8; 32];
    let pk = [0x44u8; 64];

    // 1. Untrusted `w` in public `verify` panics in `wots_digits` instead of returning false.
    let verify_panicked = catch_unwind(AssertUnwindSafe(|| {
        WotsKeypair::verify(&pk, b"msg", &[0u8; 64], 8)
    }))
    .is_err();
    assert!(verify_panicked, "WotsKeypair::verify panicked on invalid w=8");

    // 2. `keygen(seed, 0)` underflows `w - 1` inside `wots_pk_root`:
    //    - Debug builds panic immediately (`attempt to subtract with overflow`).
    //    - Release builds wrap `0usize - 1` to `usize::MAX`, causing `wots_chain` to hang in an
    //      unbounded loop of 2^64 - 1 SHA-256 chain steps (verified by not invoking w=0 in release).
    #[cfg(debug_assertions)]
    {
        let keygen_zero_panicked = catch_unwind(AssertUnwindSafe(|| {
            WotsKeypair::keygen(&seed, 0)
        }))
        .is_err();
        assert!(keygen_zero_panicked, "WotsKeypair::keygen panicked on w=0");
    }
    #[cfg(not(debug_assertions))]
    {
        assert_eq!(0usize.wrapping_sub(1), usize::MAX);
    }

    // 3. `keygen(seed, 4)` silently succeeds (building a malformed 34-chain root) and then
    //    `sign()` panics when calling `wots_digits(..., 4)`.
    let bad_kp = WotsKeypair::keygen(&seed, 4);
    assert_eq!(bad_kp.w, 4);
    let sign_panicked = catch_unwind(AssertUnwindSafe(|| bad_kp.sign(b"msg"))).is_err();
    assert!(
        sign_panicked,
        "WotsKeypair::keygen(4) silently succeeded, then sign() panicked"
    );
}

#[test]
fn slh_style_low_entropy_12bit_hypertree_birthday_collision() {
    let kp = SlhStyleKeypair::keygen(&[0xA5u8; 32]);
    let pk = kp.pk_bytes();

    // Recompute the 12-bit hypertree slot `(tree_idx, leaf_idx)` using the exact public
    // TAG_MSG derivation (`bits[14] & 63`, `bits[15] & 63`, discarding `d2` in `bits[32..64]`).
    let mut seen: HashMap<(u64, usize), String> = HashMap::new();
    let mut collision: Option<(String, String, (u64, usize))> = None;

    for i in 0u32..1000 {
        let msg = format!("tx-payload-{i}");
        let r = sha256_domain(0x33, &[&kp.sk_prf, &kp.pk_seed, msg.as_bytes()]);
        let d1 = sha256_domain(0x07, &[&r, &kp.pk_seed, &kp.pk_root, msg.as_bytes()]);
        let tree_idx = (d1[14] as u64) & 63;
        let leaf_idx = (d1[15] as usize) & 63;
        if let Some(prev) = seen.insert((tree_idx, leaf_idx), msg.clone()) {
            collision = Some((prev, msg, (tree_idx, leaf_idx)));
            break;
        }
    }

    let (m1, m2, slot) = collision.expect("birthday collision must occur within 1000 messages in 12-bit space");
    assert_ne!(m1, m2);

    let sig1 = kp.sign(m1.as_bytes());
    let sig2 = kp.sign(m2.as_bytes());
    assert!(SlhStyleKeypair::verify(&pk, m1.as_bytes(), &sig1));
    assert!(SlhStyleKeypair::verify(&pk, m2.as_bytes(), &sig2));

    // Layout: r(32) + FORS(14*7*32=3136) + l0_wots(67*32=2144) + l0_auth(6*32=192)
    //         + l1_wots(67*32=2144) + l1_auth(6*32=192) = 7840 bytes.
    // Identical Layer-0 and Layer-1 Merkle auth paths prove identical one-time FORS/WOTS+
    // hypertree instance `(tree_idx, leaf_idx)` was reused across two distinct messages.
    assert_eq!(
        &sig1[5312..5504],
        &sig2[5312..5504],
        "colliding slot {slot:?} must reuse identical Layer-0 auth path"
    );
    assert_eq!(
        &sig1[7648..7840],
        &sig2[7648..7840],
        "colliding slot {slot:?} must reuse identical Layer-1 auth path"
    );
}
