//! The harness must pass linear work and fail quadratic work by each of its
//! two measures, and must refuse to run without the counting allocator.

work_harness::count_allocations!();

use std::hint::black_box;
use work_harness::{allocations, assert_near_linear};

fn panics(f: impl FnOnce() + std::panic::UnwindSafe) -> String {
    let e = std::panic::catch_unwind(f).expect_err("expected a panic");
    e.downcast_ref::<String>().cloned().unwrap_or_default()
}

#[test]
fn counts_this_threads_allocations() {
    let (bytes, calls, v) = allocations(|| vec![0u8; 1000]);
    assert_eq!((bytes, calls, v.len()), (1000, 1, 1000));
    let (bytes, calls, ()) = allocations(|| ());
    assert_eq!((bytes, calls), (0, 0));
}

#[test]
fn linear_work_passes() {
    assert_near_linear(
        "sum",
        20_000,
        |k| (0..k as u64).collect::<Vec<_>>(),
        |v| {
            let copy: Vec<u64> = v.iter().map(|x| x * 3).collect();
            assert_eq!(copy.len(), v.len());
            black_box(copy);
        },
    );
}

#[test]
fn n_log_n_work_passes() {
    assert_near_linear(
        "sort",
        20_000,
        |k| (0..k as u64).rev().collect::<Vec<_>>(),
        |v| {
            let mut s = v.clone();
            s.sort_unstable();
            black_box(s);
        },
    );
}

/// Quadratic allocation is caught by the deterministic half alone: the time
/// half never runs, so this cannot pass on a fast machine.
#[test]
fn quadratic_allocation_fails() {
    let msg = panics(|| {
        assert_near_linear(
            "prefixes",
            200,
            |k| k,
            |&k| {
                let all: Vec<Vec<u8>> = (0..k).map(|i| vec![1u8; i]).collect();
                black_box(all);
            },
        )
    });
    assert!(msg.contains("prefixes: bytes allocated grew"), "{msg}");
}

/// A quadratic loop that allocates nothing beyond its input is caught by the
/// time half.
#[test]
fn quadratic_time_without_allocation_fails() {
    let msg = panics(|| {
        assert_near_linear(
            "pairs",
            400,
            |k| (0..k as u64).collect::<Vec<_>>(),
            |v| {
                let dup = v.iter().enumerate().any(|(i, a)| v[..i].contains(a));
                assert!(!black_box(dup));
            },
        )
    });
    assert!(msg.contains("pairs: time grew"), "{msg}");
}

/// A quadratic loop whose run at `n` is far below the 2 ms window still has
/// its ratio measured once runs are batched, so it cannot pass on an
/// absolute bound (DeepSeek's case on #341).
#[test]
fn quadratic_time_with_a_tiny_base_fails() {
    let msg = panics(|| {
        assert_near_linear(
            "small pairs",
            32,
            |k| (0..k as u64).collect::<Vec<_>>(),
            |v| {
                let dup = v.iter().enumerate().any(|(i, a)| v[..i].contains(a));
                assert!(!black_box(dup));
            },
        )
    });
    assert!(msg.contains("small pairs: time grew"), "{msg}");
}

/// Constant work (a refusal before any per-item work) passes, through the
/// floor used when even a batch is too fast to time.
#[test]
fn constant_work_passes() {
    assert_near_linear(
        "length check",
        1_000,
        |k| vec![0u8; k],
        |v| assert!(black_box(v.len()) > 0),
    );
}
