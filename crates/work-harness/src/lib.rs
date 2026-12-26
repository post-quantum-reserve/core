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
//! * **Time**, per run, from the fastest of several interleaved windows at
//!   each size, measured as this thread's CPU time on Unix, so time spent
//!   preempted is not counted. The `n` window holds eight times as many runs as the `8n`
//!   window, so both last about as long and load on a shared runner affects
//!   them alike; the check fails only if three attempts all exceed the limit
//!   (or one exceeds it twice over).
//!   A ratio does not depend on the machine's speed. This half is the only
//!   one that sees a quadratic loop that allocates nothing (a nested
//!   `iter().any`).
//!
//! Linear work gives a ratio near 8, `n log n` a little more, and quadratic
//! work 64. The limit is [`MAX_RATIO`] (24), well clear of both. The one
//! exception is work too fast to time even in a batch (see
//! [`assert_near_linear`]), which is held to an absolute bound instead.
//!
//! [`peak_memory`] measures the other claim a hostile input can break, how
//! much memory is held at once, for a comparison with a hand-worked bound.
//!
//! [`held_by_all`] and [`most_held_by_all`] measure the same for all threads together. They need
//! [`count_all_threads!`] instead of [`count_allocations!`].
//!
//! A test binary that uses the harness must install the allocator once with
//! [`count_allocations!`]; the harness refuses to run without it, so a
//! forgotten line cannot turn the allocation half into a silent pass.
//!
//! This crate is a dev-dependency only. Its `unsafe` code is the allocator
//! shim, which forwards every call unchanged to [`std::alloc::System`], and
//! one `clock_gettime` call.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;
#[cfg(not(unix))]
use std::time::Instant;

/// Largest accepted ratio of work at `8n` to work at `n`.
pub const MAX_RATIO: f64 = 24.0;

/// The larger size is this many times the smaller.
pub const SCALE: usize = 8;

/// Timed windows per size in one attempt, interleaved; the fastest counts.
const RUNS: usize = 7;

/// The time half fails only when every one of this many attempts exceeds
/// [`MAX_RATIO`], or at once when one attempt exceeds twice that. Quadratic
/// work exceeds it every time; load on a shared runner rarely does so three
/// times in a row.
const ATTEMPTS: usize = 3;

/// Runs are batched until a window at `n` takes at least this long, so that
/// timer resolution does not dominate the ratio.
const MIN_BASE_TIME: Duration = Duration::from_millis(2);

/// At most this many runs at `8n` per window (and [`SCALE`] times as many at
/// `n`) while looking for [`MIN_BASE_TIME`].
const MAX_REPS: u32 = 1 << 10;

/// A window at `n` shorter than this, even after batching, is constant work
/// that cannot be timed as a ratio; the `8n` window is then compared with
/// this floor instead.
const MIN_MEASURABLE: Duration = Duration::from_micros(50);

static INSTALLED: AtomicBool = AtomicBool::new(false);

thread_local! {
    static BYTES: Cell<u64> = const { Cell::new(0) };
    static CALLS: Cell<u64> = const { Cell::new(0) };
    /// Bytes this thread holds (allocated less freed), and the most it has
    /// held since [`peak_memory`] last reset it. Signed: a thread may free
    /// what another allocated.
    static LIVE: Cell<i64> = const { Cell::new(0) };
    static PEAK: Cell<i64> = const { Cell::new(0) };
}

/// A global allocator that forwards to [`System`] and counts, per thread, the
/// bytes and calls of every allocation and reallocation, and the bytes held.
pub struct CountingAlloc;

fn note(bytes: usize) {
    INSTALLED.store(true, Ordering::Relaxed);
    // `try_with`: allocations during thread teardown are forwarded uncounted.
    let _ = BYTES.try_with(|b| b.set(b.get().saturating_add(bytes as u64)));
    let _ = CALLS.try_with(|c| c.set(c.get().saturating_add(1)));
    let _ = LIVE.try_with(|l| {
        l.set(l.get() + bytes as i64);
        let _ = PEAK.try_with(|p| p.set(p.get().max(l.get())));
    });
}

fn note_freed(bytes: usize) {
    let _ = LIVE.try_with(|l| l.set(l.get() - bytes as i64));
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
        note_freed(layout.size());
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // The old and the new block count together, as when the data moves.
        note(new_size);
        note_freed(layout.size());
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

/// Bytes all threads hold, and the most since [`most_held_by_all`] last reset it.
static ALL_LIVE: AtomicI64 = AtomicI64::new(0);
static ALL_PEAK: AtomicI64 = AtomicI64::new(0);

/// A global allocator that forwards to [`CountingAlloc`] and also counts the bytes that all
/// threads hold together.
pub struct CountingAllThreads;

fn note_all(change: i64) {
    let live = ALL_LIVE.fetch_add(change, Ordering::SeqCst) + change;
    ALL_PEAK.fetch_max(live, Ordering::SeqCst);
}

// SAFETY: every method forwards its arguments unchanged to `CountingAlloc`, which upholds the
// `GlobalAlloc` contract; the counting touches only atomics and never allocates.
unsafe impl GlobalAlloc for CountingAllThreads {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_all(layout.size() as i64);
        CountingAlloc.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_all(layout.size() as i64);
        CountingAlloc.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        note_all(-(layout.size() as i64));
        CountingAlloc.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_all(new_size as i64);
        note_all(-(layout.size() as i64));
        CountingAlloc.realloc(ptr, layout, new_size)
    }
}

/// Install [`CountingAllThreads`] as this binary's global allocator.
#[macro_export]
macro_rules! count_all_threads {
    () => {
        #[global_allocator]
        static WORK_HARNESS_ALLOC: $crate::CountingAllThreads = $crate::CountingAllThreads;
    };
}

/// Bytes that all threads hold now. Starts a new measurement for [`most_held_by_all`].
///
/// Panics when [`count_all_threads!`] was not used in this binary.
pub fn held_by_all() -> i64 {
    let one = std::hint::black_box(Box::new(0u8));
    let live = ALL_LIVE.load(Ordering::SeqCst);
    assert!(
        live > 0,
        "add work_harness::count_all_threads!(); to this test file"
    );
    drop(one);
    ALL_PEAK.store(live, Ordering::SeqCst);
    live
}

/// The most bytes that all threads held at once since the last call of [`held_by_all`]. Only a test
/// binary with a single test can use it, because tests run at the same time.
pub fn most_held_by_all() -> i64 {
    ALL_PEAK.load(Ordering::SeqCst)
}

fn require_installed() {
    drop(std::hint::black_box(Box::new(0u8)));
    assert!(
        INSTALLED.load(Ordering::Relaxed),
        "add work_harness::count_allocations!(); to this test file"
    );
}

/// Bytes and calls allocated on this thread while `f` runs.
///
/// Panics when [`count_allocations!`] was not used in this binary, which
/// would make both counts zero and any comparison of them pass.
pub fn allocations<R>(f: impl FnOnce() -> R) -> (u64, u64, R) {
    require_installed();
    let (b0, c0) = (BYTES.with(Cell::get), CALLS.with(Cell::get));
    let r = f();
    let (b1, c1) = (BYTES.with(Cell::get), CALLS.with(Cell::get));
    (b1 - b0, c1 - c0, r)
}

/// The most bytes this thread held at once while `f` ran, above what it held
/// before. For the claim "this input cannot fill the memory", which
/// [`allocations`] can only bound from above, since it also counts what was
/// freed again. Memory other threads hold is not counted.
///
/// Panics when [`count_allocations!`] was not used in this binary.
pub fn peak_memory<R>(f: impl FnOnce() -> R) -> (u64, R) {
    require_installed();
    let base = LIVE.with(Cell::get);
    let outer = PEAK.with(|p| p.replace(base));
    let r = f();
    let peak = PEAK.with(Cell::get);
    PEAK.with(|p| p.set(outer.max(peak)));
    ((peak - base).max(0) as u64, r)
}

/// CPU time this thread spends while `f` runs (wall time where there is no
/// per-thread clock). For comparing a refusal against a small baseline, not
/// for an absolute limit.
pub fn cpu_time<R>(f: impl FnOnce() -> R) -> (Duration, R) {
    let t0 = thread_cpu_time();
    let r = f();
    (thread_cpu_time().saturating_sub(t0), r)
}

/// CPU time used by this thread so far. Time the thread spends preempted on a
/// busy runner is not counted, so load does not inflate one window more than
/// the other.
#[cfg(unix)]
fn thread_cpu_time() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_THREAD_CPUTIME_ID) failed");
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// Elsewhere wall time, measured from the first call.
#[cfg(not(unix))]
fn thread_cpu_time() -> Duration {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed()
}

/// The time that `clock` shows for `reps` back-to-back runs.
fn window<I>(clock: &impl Fn() -> Duration, input: &I, reps: u32, run: &impl Fn(&I)) -> Duration {
    let t = clock();
    for _ in 0..reps {
        run(input);
    }
    clock().saturating_sub(t)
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
/// The time half batches runs (at most [`MAX_REPS`] at `8n`) until a window
/// at `n` takes [`MIN_BASE_TIME`], and fails only if all [`ATTEMPTS`]
/// attempts exceed the limit. Work too fast to time even then (under
/// [`MIN_MEASURABLE`] per window at `n`) is compared with that floor instead,
/// which bounds it but cannot tell linear from quadratic: choose `n` so that
/// the work at `n` is measurable, and so that a quadratic regression still
/// finishes in seconds at `8n`.
///
/// Panics, naming `what`, when either ratio exceeds [`MAX_RATIO`], or when
/// [`count_allocations!`] was not used in this binary.
pub fn assert_near_linear<I>(what: &str, n: usize, build: impl Fn(usize) -> I, run: impl Fn(&I)) {
    assert_near_linear_by(thread_cpu_time, what, n, build, run);
}

/// [`assert_near_linear`] with the clock as a parameter, so that a test of the time half can count
/// steps instead of measuring them.
fn assert_near_linear_by<I>(
    clock: impl Fn() -> Duration,
    what: &str,
    n: usize,
    build: impl Fn(usize) -> I,
    run: impl Fn(&I),
) {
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

    // Time the n side over SCALE times as many runs as the 8n side, so that
    // both windows last about as long for linear work and are equally
    // exposed to preemption on a busy runner. Runs are batched rather than n
    // grown: a larger input than the caller chose can outgrow the CPU caches,
    // and the ratio would then measure memory, not the algorithm.
    let mut reps: u32 = 1;
    while window(&clock, &small, SCALE as u32 * reps, &run) < MIN_BASE_TIME && reps < MAX_REPS {
        reps *= 2;
    }
    let mut last = String::new();
    for _ in 0..ATTEMPTS {
        // Interleaved, so a burst of load hits both sides alike.
        let (mut ts, mut tb) = (Duration::MAX, Duration::MAX);
        for _ in 0..RUNS {
            ts = ts.min(window(&clock, &small, SCALE as u32 * reps, &run));
            tb = tb.min(window(&clock, &big, reps, &run));
        }
        let r = if ts >= MIN_MEASURABLE {
            // Per-run time at 8n over per-run time at n.
            SCALE as f64 * tb.as_secs_f64() / ts.as_secs_f64()
        } else {
            // Under a few nanoseconds per run even after batching: constant
            // work, such as a refusal that stops early. A ratio of two such
            // times is noise, so measure the 8n window against the floor.
            SCALE as f64 * tb.as_secs_f64() / MIN_MEASURABLE.as_secs_f64()
        };
        if r <= MAX_RATIO {
            return;
        }
        let clear = r > 2.0 * MAX_RATIO;
        last = format!(
            "{what}: time grew {r:.1}x from n = {n} to {} ({ts:?} for {} runs at n, {tb:?} for {reps} at 8n); near-linear work grows at most {MAX_RATIO}x",
            n * SCALE,
            SCALE as u32 * reps
        );
        if clear {
            // Far past the limit: retrying would only make a quadratic
            // regression slower to report.
            panic!("{last}");
        }
    }
    panic!("{last} (in each of {ATTEMPTS} attempts)");
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::count_allocations!();

    /// A quadratic loop whose run at `n` is far below the 2 ms window still has its ratio measured
    /// once runs are batched, so it cannot pass on an absolute bound (DeepSeek's case on #341).
    ///
    /// The clock counts comparisons, one nanosecond each. With real time this test once failed in CI:
    /// at so small a size, what an item costs besides its comparisons brings the ratio near the limit.
    #[test]
    fn quadratic_time_with_a_tiny_base_fails() {
        let steps = Cell::new(0u64);
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_near_linear_by(
                || Duration::from_nanos(steps.get()),
                "small pairs",
                32,
                |k| (0..k).collect::<Vec<_>>(),
                |v| {
                    let dup = v.iter().enumerate().any(|(i, a)| {
                        v[..i].iter().any(|b| {
                            steps.set(steps.get() + 1);
                            a == b
                        })
                    });
                    assert!(!dup);
                },
            )
        }))
        .expect_err("expected a panic");
        // By hand: k items take k(k-1)/2 comparisons, so 496 at 32 and 32,640 at 256, which is
        // 65.8 times as many. 8 * 512 runs are the first batch at n to reach 2 ms.
        assert_eq!(
            failure.downcast_ref::<String>().map(String::as_str),
            Some(
                "small pairs: time grew 65.8x from n = 32 to 256 (2.031616ms for 4096 runs at n, \
                 16.71168ms for 512 at 8n); near-linear work grows at most 24x"
            )
        );
    }
}
