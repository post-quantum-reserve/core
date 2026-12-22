//! Test-only harness for the claim "this input cannot cause superlinear work".
//!
//! Reviews of the Aegis crates kept finding quadratic or unbounded work on
//! hostile input (duplicate-key scans, per-input rehashing, preallocation
//! from an untrusted count), and the tests that guarded the fixes compared
//! wall time against an absolute limit. Such a test passes a quadratic loop
//! on a fast machine and fails a linear one on a slow CI runner.
//! [`assert_near_linear`] instead runs the same workload at `n` and `8n` and
//! compares the two:
//!
//! * **Allocations** (bytes and calls), counted per thread by
//!   [`CountingAlloc`]. For a fixed input these are deterministic, so this
//!   half never flakes. It catches allocation that grows faster than the
//!   input: preallocating from a forged count, cloning a pool per item.
//! * **Time**, the fastest of several runs at each size. A ratio does not
//!   depend on the machine's speed. This half is the only one that sees a
//!   quadratic loop that allocates nothing (a nested `iter().any`).
//!
//! Linear work gives a ratio near 8, `n log n` a little more, and quadratic
//! work 64. The limit is [`MAX_RATIO`] (24), well clear of both.
//!
//! A test binary that uses the harness must install the allocator once with
//! [`count_allocations!`]; the harness refuses to run without it, so a
//! forgotten line cannot turn the allocation half into a silent pass.
//!
//! This crate is a dev-dependency only. Its one `unsafe` block is the
//! allocator shim, which forwards every call unchanged to
//! [`std::alloc::System`].

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Largest accepted ratio of work at `8n` to work at `n`.
pub const MAX_RATIO: f64 = 24.0;

/// The larger size is this many times the smaller.
pub const SCALE: usize = 8;

/// Timed runs per size; the fastest counts.
const RUNS: usize = 5;

/// The time half repeats each run until one batch at `n` takes at least this
/// long, so that timer resolution does not dominate the ratio.
const MIN_BASE_TIME: Duration = Duration::from_millis(2);

/// At most this many runs per batch while looking for [`MIN_BASE_TIME`].
const MAX_REPS: u32 = 1 << 10;

static INSTALLED: AtomicBool = AtomicBool::new(false);

thread_local! {
    static BYTES: Cell<u64> = const { Cell::new(0) };
    static CALLS: Cell<u64> = const { Cell::new(0) };
}

/// A global allocator that forwards to [`System`] and counts, per thread, the
/// bytes and calls of every allocation and reallocation.
pub struct CountingAlloc;

fn note(bytes: usize) {
    INSTALLED.store(true, Ordering::Relaxed);
    // `try_with`: allocations during thread teardown are forwarded uncounted.
    let _ = BYTES.try_with(|b| b.set(b.get().saturating_add(bytes as u64)));
    let _ = CALLS.try_with(|c| c.set(c.get().saturating_add(1)));
}

// SAFETY: every method forwards its arguments unchanged to `System`, which
// upholds the `GlobalAlloc` contract; the counting touches only const-
// initialised thread-locals and never allocates.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        System.realloc(ptr, layout, new_size)
    }
}

/// Install [`CountingAlloc`] as this binary's global allocator. Put it once at
/// the top level of each test file that calls [`assert_near_linear`].
#[macro_export]
macro_rules! count_allocations {
    () => {
        #[global_allocator]
        static WORK_HARNESS_ALLOC: $crate::CountingAlloc = $crate::CountingAlloc;
    };
}

/// Bytes and calls allocated on this thread while `f` runs.
pub fn allocations<R>(f: impl FnOnce() -> R) -> (u64, u64, R) {
    let (b0, c0) = (BYTES.with(Cell::get), CALLS.with(Cell::get));
    let r = f();
    let (b1, c1) = (BYTES.with(Cell::get), CALLS.with(Cell::get));
    (b1 - b0, c1 - c0, r)
}

/// The fastest of [`RUNS`] batches, each `reps` back-to-back runs.
fn fastest<I>(input: &I, reps: u32, run: &impl Fn(&I)) -> Duration {
    (0..RUNS)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..reps {
                run(input);
            }
            t.elapsed()
        })
        .min()
        .unwrap_or_default()
}

fn ratio(big: u64, small: u64) -> f64 {
    // +1 on both sides: a workload that allocates nothing at either size has
    // ratio 1, and one that starts allocating only at 8n is still measured.
    (big as f64 + 1.0) / (small as f64 + 1.0)
}

/// Assert that `run` does near-linear work in the size of its input.
///
/// `build(k)` makes an input of size `k` (it is not measured); `run` does the
/// work under test and should assert its own result, so that a refusal path
/// that skips the work cannot pass. Both halves use sizes `n` and `8n` only.
/// The time half batches runs (at most [`MAX_REPS`]) until a batch at `n`
/// takes [`MIN_BASE_TIME`]; work that stays faster than that is held to an
/// absolute limit instead of a ratio. Choose `n` so that a quadratic
/// regression still finishes in seconds at `8n`.
///
/// Panics, naming `what`, when either ratio exceeds [`MAX_RATIO`], or when
/// [`count_allocations!`] was not used in this binary.
pub fn assert_near_linear<I>(what: &str, n: usize, build: impl Fn(usize) -> I, run: impl Fn(&I)) {
    assert!(n > 0, "{what}: n must be positive");
    // A warm-up run also proves the allocator is installed: any test workload
    // allocates (the inputs themselves do).
    let small = build(n);
    let big = build(n * SCALE);
    assert!(
        INSTALLED.load(Ordering::Relaxed),
        "{what}: add work_harness::count_allocations!(); to this test file"
    );
    run(&small);
    let (bs, cs, ()) = allocations(|| run(&small));
    let (bb, cb, ()) = allocations(|| run(&big));
    for (label, b, s) in [("bytes allocated", bb, bs), ("allocations", cb, cs)] {
        let r = ratio(b, s);
        assert!(
            r <= MAX_RATIO,
            "{what}: {label} grew {r:.1}x from n = {n} to {} ({s} -> {b}); near-linear work grows at most {MAX_RATIO}x",
            n * SCALE
        );
    }

    // Repeat each run until one batch at n takes MIN_BASE_TIME, rather than
    // growing n: a larger input than the caller chose can outgrow the CPU
    // caches, and the ratio would then measure memory, not the algorithm.
    let mut reps = 1;
    let mut ts = fastest(&small, reps, &run);
    while ts < MIN_BASE_TIME && reps < MAX_REPS {
        reps *= 2;
        ts = fastest(&small, reps, &run);
    }
    let tb = fastest(&big, reps, &run);
    if ts < MIN_BASE_TIME {
        // Still too fast to time (a refusal that stops early, say): a ratio of
        // two such times is mostly noise, so bound the larger batch by what
        // near-linear growth from the time floor allows instead.
        let limit = MIN_BASE_TIME.mul_f64(MAX_RATIO);
        assert!(
            tb <= limit,
            "{what}: {reps} runs at n = {} took {tb:?}, over {limit:?}",
            n * SCALE
        );
        return;
    }
    let r = tb.as_secs_f64() / ts.as_secs_f64();
    assert!(
        r <= MAX_RATIO,
        "{what}: time grew {r:.1}x from n = {n} to {} ({ts:?} -> {tb:?} for {reps} runs); near-linear work grows at most {MAX_RATIO}x",
        n * SCALE
    );
}
