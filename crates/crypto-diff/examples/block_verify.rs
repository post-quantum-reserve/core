//! 264-signature block verification benchmark for `ARCHITECTURE.md`
//! section 5 gate 3 (issue #65).
//!
//! Measures pure-mode `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s` signature
//! verification across both implementations wrapped by `crypto-diff`
//! (RustCrypto `slh-dsa` and `integritychain/fips205`) on one thread and on all
//! available cores (`std::thread` only). The signatures are random, so they
//! take about 56% of the worst case's hashing; `BENCHMARKS.md` says how to
//! scale the times to it. Key generation and signing happen
//! outside the timed region across all available cores.

use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::num::NonZeroUsize;
use std::process::{self, Command};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Barrier;
use std::time::{Duration, Instant};

use crypto_diff::slh_dsa::{sha2_128s, shake_128s, PK_LEN, SIG_LEN, SK_LEN};

// The FIPS 205 model of the crypto-diff tests, for `--slow` signatures.
#[path = "../tests/support/slh_model.rs"]
mod model;

const FULL_BLOCK_SIGS: usize = 264;
const QUICK_BLOCK_SIGS: usize = 8;
const SEED_LEN: usize = 16;
const MSG_LEN: usize = 32;
const EMPTY_CTX: &[u8] = b"";
const WARMUP_RUNS: usize = 1;
const MEASURED_RUNS: usize = 10;
/// Candidate siblings tried per layer for a `--slow` signature: the best of
/// 2^16 layers takes about 380 chain steps, against 267 for a random layer
/// and 510 at most (`tests/slh_dsa_work.rs`).
const SLOW_TRIES: u32 = 1 << 16;

type KeygenFn = fn(&[u8], &[u8], &[u8]) -> (Vec<u8>, Vec<u8>);
type SignSlhFn = fn(&[u8], &[u8], &[u8], Option<&[u8]>) -> Vec<u8>;
type SignFipsFn = fn(&[u8], &[u8], &[u8], bool) -> Vec<u8>;
type VerifyFn = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CliOptions {
    json: bool,
    quick: bool,
    slow: bool,
    help: bool,
}

#[derive(Clone)]
struct Triple {
    pk: [u8; PK_LEN],
    msg: [u8; MSG_LEN],
    sig: Vec<u8>,
}

struct SchemeOps {
    name: &'static str,
    scheme_tag: u8,
    keygen: KeygenFn,
    sign_slh: SignSlhFn,
    sign_fips: SignFipsFn,
    verify_slh: VerifyFn,
    verify_fips: VerifyFn,
}

struct EnvironmentInfo {
    cpu_model: String,
    arch: String,
    cores: Option<usize>,
    os: String,
    rustc_version: String,
    git_commit: String,
    cpu_sha256_instructions: &'static str,
    rustc_target_feature_sha256: &'static str,
    debug_assertions: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TimingStats {
    median_ns: u128,
    min_ns: u128,
    max_ns: u128,
}

struct BenchRecord {
    scheme: &'static str,
    implementation: &'static str,
    threads_mode: &'static str,
    threads: usize,
    all_valid_accepted: bool,
    invalid_last_sig_rejected: bool,
    stats: TimingStats,
}

/// Deterministic `SplitMix64` stream (Sebastiano Vigna, 2015, public-domain
/// reference constants) for deriving fixed keygen seeds and 32-byte messages.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

fn parse_args_from<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut opts = CliOptions {
        json: false,
        quick: false,
        slow: false,
        help: false,
    };
    for raw in args {
        match raw.as_ref() {
            "--json" => opts.json = true,
            "--quick" => opts.quick = true,
            "--slow" => opts.slow = true,
            "--help" | "-h" => opts.help = true,
            other => return Err(format!("unrecognized argument: {other}")),
        }
    }
    Ok(opts)
}

fn usage() -> &'static str {
    "Usage: cargo run --release -p crypto-diff --example block_verify -- [--json] [--quick] [--slow]"
}

fn derive_triple_inputs(
    scheme_tag: u8,
    index: usize,
) -> (
    [u8; SEED_LEN],
    [u8; SEED_LEN],
    [u8; SEED_LEN],
    [u8; MSG_LEN],
) {
    let idx_u64 = u64::try_from(index).expect("triple index fits in u64");
    let domain = 0x5051_5242_0000_0000_u64 ^ (u64::from(scheme_tag) << 32) ^ idx_u64;
    let mut rng = SplitMix64::new(domain);
    let mut sk_seed = [0u8; SEED_LEN];
    let mut sk_prf = [0u8; SEED_LEN];
    let mut pk_seed = [0u8; SEED_LEN];
    let mut msg = [0u8; MSG_LEN];
    rng.fill_bytes(&mut sk_seed);
    rng.fill_bytes(&mut sk_prf);
    rng.fill_bytes(&mut pk_seed);
    rng.fill_bytes(&mut msg);
    (sk_seed, sk_prf, pk_seed, msg)
}

fn build_worker_batch(
    ops: &SchemeOps,
    count: usize,
    next_index: &AtomicUsize,
    slow: bool,
) -> Vec<(usize, Triple)> {
    let mut batch = Vec::new();
    loop {
        let idx = next_index.fetch_add(1, Ordering::Relaxed);
        if idx >= count {
            break;
        }
        let (sk_seed, sk_prf, pk_seed, msg) = derive_triple_inputs(ops.scheme_tag, idx);
        if slow {
            batch.push((idx, slow_triple(ops, idx, sk_seed, sk_prf, pk_seed, msg)));
            continue;
        }
        let (pk_vec, sk_vec) = (ops.keygen)(&sk_seed, &sk_prf, &pk_seed);
        assert_eq!(pk_vec.len(), PK_LEN, "unexpected public key length");
        assert_eq!(sk_vec.len(), SK_LEN, "unexpected secret key length");

        // Pure FIPS 205 deterministic signing with empty context. Index 0
        // cross-checks byte parity between slh-dsa and fips205; remaining
        // indices alternate both wrappers to exercise both implementations.
        let sig = if idx == 0 {
            let sig_a = (ops.sign_slh)(&sk_vec, &msg, EMPTY_CTX, None);
            let sig_b = (ops.sign_fips)(&sk_vec, &msg, EMPTY_CTX, false);
            assert_eq!(sig_a, sig_b, "deterministic pure signature divergence");
            sig_a
        } else if idx.is_multiple_of(2) {
            (ops.sign_slh)(&sk_vec, &msg, EMPTY_CTX, None)
        } else {
            (ops.sign_fips)(&sk_vec, &msg, EMPTY_CTX, false)
        };
        assert_eq!(sig.len(), SIG_LEN, "unexpected signature length");

        let pk: [u8; PK_LEN] = pk_vec.try_into().expect("validated PK_LEN");
        batch.push((idx, Triple { pk, msg, sig }));
    }
    batch
}

/// A signature that both crates accept but that verifies slowly: see
/// `Signer::sign_slow` in `tests/support/slh_model.rs`. Index 0 checks that
/// the model's public key is the crates' for the same seeds.
fn slow_triple(
    ops: &SchemeOps,
    idx: usize,
    sk_seed: [u8; SEED_LEN],
    sk_prf: [u8; SEED_LEN],
    pk_seed: [u8; SEED_LEN],
    msg: [u8; MSG_LEN],
) -> Triple {
    let set = match ops.scheme_tag {
        0x01 => model::Set::Sha2,
        _ => model::Set::Shake,
    };
    let signer = model::Signer::new(set, sk_seed, pk_seed);
    let pk_vec = signer.pk();
    if idx == 0 {
        let (crate_pk, _) = (ops.keygen)(&sk_seed, &sk_prf, &pk_seed);
        assert_eq!(pk_vec, crate_pk, "model public key divergence");
    }
    let top = signer.top_tree();
    let mprime = [&[0u8, 0][..], &msg].concat();
    let sig = signer.sign_slow(&mprime, &sk_prf, SLOW_TRIES, &top);
    assert_eq!(sig.len(), SIG_LEN, "unexpected signature length");
    let pk: [u8; PK_LEN] = pk_vec.try_into().expect("validated PK_LEN");
    Triple { pk, msg, sig }
}

fn assert_distinct_triples(triples: &[Triple]) {
    let count = triples.len();
    let pks: HashSet<[u8; PK_LEN]> = triples.iter().map(|t| t.pk).collect();
    let msgs: HashSet<[u8; MSG_LEN]> = triples.iter().map(|t| t.msg).collect();
    let sigs: HashSet<&[u8]> = triples.iter().map(|t| t.sig.as_slice()).collect();
    assert_eq!(pks.len(), count, "generated public keys are not distinct");
    assert_eq!(msgs.len(), count, "generated messages are not distinct");
    assert_eq!(sigs.len(), count, "generated signatures are not distinct");
}

fn build_scheme_triples(ops: &SchemeOps, count: usize, threads: usize, slow: bool) -> Vec<Triple> {
    assert!(count > 0, "signature count must be positive");
    let worker_count = threads.max(1).min(count);
    let next_index = AtomicUsize::new(0);

    let batches: Vec<Vec<(usize, Triple)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count.saturating_sub(1));
        for _ in 0..worker_count.saturating_sub(1) {
            handles.push(scope.spawn(|| build_worker_batch(ops, count, &next_index, slow)));
        }
        let mut out = Vec::with_capacity(worker_count);
        out.push(build_worker_batch(ops, count, &next_index, slow));
        for handle in handles {
            out.push(handle.join().expect("signing worker panicked"));
        }
        out
    });

    let mut slots: Vec<Option<Triple>> = (0..count).map(|_| None).collect();
    for batch in batches {
        for (idx, triple) in batch {
            assert!(slots[idx].is_none(), "duplicate triple slot");
            slots[idx] = Some(triple);
        }
    }

    let triples: Vec<Triple> = slots
        .into_iter()
        .map(|slot| slot.expect("every triple slot populated"))
        .collect();
    assert_distinct_triples(&triples);
    triples
}

#[inline]
fn verify_one(triple: &Triple, verify_fn: VerifyFn) -> bool {
    std::hint::black_box(verify_fn(
        std::hint::black_box(&triple.pk),
        std::hint::black_box(&triple.msg),
        std::hint::black_box(EMPTY_CTX),
        std::hint::black_box(&triple.sig),
    ))
}

fn verify_block_single(triples: &[Triple], verify_fn: VerifyFn) -> usize {
    let mut valid_count = 0usize;
    for triple in triples {
        if verify_one(triple, verify_fn) {
            valid_count += 1;
        }
    }
    valid_count
}

fn verify_block_parallel_once(triples: &[Triple], verify_fn: VerifyFn, threads: usize) -> usize {
    let worker_count = threads.max(1).min(triples.len().max(1));
    if worker_count <= 1 {
        return verify_block_single(triples, verify_fn);
    }
    let next_index = AtomicUsize::new(0);
    let valid_total = AtomicUsize::new(0);

    std::thread::scope(|scope| {
        for _ in 0..worker_count.saturating_sub(1) {
            scope.spawn(|| {
                let mut local_valid = 0usize;
                loop {
                    let idx = next_index.fetch_add(1, Ordering::Relaxed);
                    if idx >= triples.len() {
                        break;
                    }
                    if verify_one(&triples[idx], verify_fn) {
                        local_valid += 1;
                    }
                }
                valid_total.fetch_add(local_valid, Ordering::Relaxed);
            });
        }

        let mut main_valid = 0usize;
        loop {
            let idx = next_index.fetch_add(1, Ordering::Relaxed);
            if idx >= triples.len() {
                break;
            }
            if verify_one(&triples[idx], verify_fn) {
                main_valid += 1;
            }
        }
        valid_total.fetch_add(main_valid, Ordering::Relaxed);
    });

    valid_total.load(Ordering::Relaxed)
}

fn assert_invalid_last_signature_rejected(
    triples: &[Triple],
    verify_fn: VerifyFn,
    all_cores_threads: usize,
) -> bool {
    assert!(!triples.is_empty(), "block must be non-empty");
    let mut corrupted = triples.to_vec();
    let last = corrupted.len() - 1;
    // Flip a bit in the top hypertree authentication path byte of the last signature.
    corrupted[last].sig[SIG_LEN - 1] ^= 0x01;

    let single_valid = verify_block_single(&corrupted, verify_fn);
    let single_accepted = single_valid == corrupted.len();
    assert!(
        !single_accepted,
        "single-thread verifier accepted invalid block"
    );
    assert_eq!(single_valid, corrupted.len() - 1);

    let parallel_valid = verify_block_parallel_once(&corrupted, verify_fn, all_cores_threads);
    let parallel_accepted = parallel_valid == corrupted.len();
    assert!(
        !parallel_accepted,
        "all-cores verifier accepted invalid block"
    );
    assert_eq!(parallel_valid, corrupted.len() - 1);

    true
}

fn compute_stats(samples: &[Duration]) -> TimingStats {
    assert!(!samples.is_empty(), "samples must not be empty");
    let mut nanos: Vec<u128> = samples.iter().map(Duration::as_nanos).collect();
    nanos.sort_unstable();
    let min_ns = nanos[0];
    let max_ns = nanos[nanos.len() - 1];
    let mid = nanos.len() / 2;
    let median_ns = if nanos.len() % 2 == 1 {
        nanos[mid]
    } else {
        nanos[mid - 1] + (nanos[mid] - nanos[mid - 1]) / 2
    };
    TimingStats {
        median_ns,
        min_ns,
        max_ns,
    }
}

fn bench_single_thread(
    triples: &[Triple],
    verify_fn: VerifyFn,
    warmup_runs: usize,
    measured_runs: usize,
) -> TimingStats {
    assert!(measured_runs >= 10, "at least 10 measured runs required");
    for _ in 0..warmup_runs {
        let valid = verify_block_single(triples, verify_fn);
        assert_eq!(valid, triples.len(), "warm-up valid block failed");
    }

    let mut samples = Vec::with_capacity(measured_runs);
    for _ in 0..measured_runs {
        let start = Instant::now();
        let valid = verify_block_single(triples, verify_fn);
        let elapsed = start.elapsed();
        assert_eq!(valid, triples.len(), "measured valid block failed");
        samples.push(elapsed);
    }
    compute_stats(&samples)
}

/// [`verify_one`], with a panic counted as a rejection. A thread that unwound
/// past the barrier would leave the others waiting for it forever; this way the
/// run ends with the "all-cores iteration failed" panic instead.
fn verify_one_caught(triple: &Triple, verify_fn: VerifyFn) -> bool {
    std::panic::catch_unwind(|| verify_one(triple, verify_fn)).unwrap_or(false)
}

fn bench_all_cores(
    triples: &[Triple],
    verify_fn: VerifyFn,
    threads: usize,
    warmup_runs: usize,
    measured_runs: usize,
) -> TimingStats {
    assert!(measured_runs >= 10, "at least 10 measured runs required");
    let worker_count = threads.max(1);
    let total_iters = warmup_runs + measured_runs;
    let barrier = Barrier::new(worker_count);
    let next_index = AtomicUsize::new(0);
    let valid_total = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);

    let mut samples = Vec::with_capacity(measured_runs);
    let mut failure: Option<(usize, usize)> = None;

    std::thread::scope(|scope| {
        for _ in 0..worker_count.saturating_sub(1) {
            scope.spawn(|| {
                for _ in 0..total_iters {
                    barrier.wait();
                    if abort.load(Ordering::Relaxed) {
                        break;
                    }
                    let mut local_valid = 0usize;
                    loop {
                        let idx = next_index.fetch_add(1, Ordering::Relaxed);
                        if idx >= triples.len() {
                            break;
                        }
                        if verify_one_caught(&triples[idx], verify_fn) {
                            local_valid += 1;
                        }
                    }
                    valid_total.fetch_add(local_valid, Ordering::Relaxed);
                    barrier.wait();
                }
            });
        }

        for iter in 0..total_iters {
            next_index.store(0, Ordering::Relaxed);
            valid_total.store(0, Ordering::Relaxed);
            // Before the barrier: a clock started after it could miss work that
            // other threads begin first. This can only read high, never low.
            let start = Instant::now();
            barrier.wait();

            let mut local_valid = 0usize;
            loop {
                let idx = next_index.fetch_add(1, Ordering::Relaxed);
                if idx >= triples.len() {
                    break;
                }
                if verify_one_caught(&triples[idx], verify_fn) {
                    local_valid += 1;
                }
            }
            valid_total.fetch_add(local_valid, Ordering::Relaxed);
            barrier.wait();
            let elapsed = start.elapsed();

            let got_valid = valid_total.load(Ordering::Relaxed);
            if got_valid != triples.len() {
                failure = Some((iter, got_valid));
                if iter + 1 < total_iters {
                    abort.store(true, Ordering::Relaxed);
                    barrier.wait();
                }
                break;
            }
            if iter >= warmup_runs {
                samples.push(elapsed);
            }
        }
    });

    if let Some((iter, got)) = failure {
        panic!("all-cores iteration {iter} failed: {got} valid");
    }
    compute_stats(&samples)
}

fn run_cmd(program: &OsString, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_proc_cpuinfo(contents: &str) -> Option<String> {
    for key in ["model name", "Model", "Hardware", "Processor", "cpu model"] {
        for line in contents.lines() {
            if let Some((lhs, rhs)) = line.split_once(':') {
                if lhs.trim().eq_ignore_ascii_case(key) {
                    let val = rhs.trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

fn parse_lscpu_model(contents: &str) -> Option<String> {
    for line in contents.lines() {
        if let Some((lhs, rhs)) = line.split_once(':') {
            if lhs.trim().eq_ignore_ascii_case("Model name") {
                let val = rhs.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn detect_cpu_model() -> String {
    if cfg!(target_os = "linux") {
        if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
            if let Some(model) = parse_proc_cpuinfo(&cpuinfo) {
                return model;
            }
        }
        if let Some(lscpu) = run_cmd(&OsString::from("lscpu"), &[]) {
            if let Some(model) = parse_lscpu_model(&lscpu) {
                return model;
            }
        }
    } else if cfg!(target_os = "macos") {
        let sysctl = OsString::from("sysctl");
        if let Some(brand) = run_cmd(&sysctl, &["-n", "machdep.cpu.brand_string"]) {
            return brand;
        }
        if let Some(hw_model) = run_cmd(&sysctl, &["-n", "hw.model"]) {
            return hw_model;
        }
    } else if cfg!(target_os = "windows") {
        if let Ok(ident) = env::var("PROCESSOR_IDENTIFIER") {
            let trimmed = ident.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "unknown".to_string()
}

fn detect_os() -> String {
    let base = env::consts::OS;
    if base.is_empty() {
        return "unknown".to_string();
    }
    if cfg!(target_os = "linux") {
        let mut pretty: Option<String> = None;
        if let Ok(os_release) = fs::read_to_string("/etc/os-release") {
            for line in os_release.lines() {
                if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                    let cleaned = rest.trim().trim_matches('"').trim();
                    if !cleaned.is_empty() {
                        pretty = Some(cleaned.to_string());
                        break;
                    }
                }
            }
        }
        let kernel = run_cmd(&OsString::from("uname"), &["-r"]);
        return match (pretty, kernel) {
            (Some(p), Some(k)) => format!("{base} ({p}, kernel {k})"),
            (Some(p), None) => format!("{base} ({p})"),
            (None, Some(k)) => format!("{base} (kernel {k})"),
            (None, None) => base.to_string(),
        };
    } else if cfg!(target_os = "macos") {
        if let Some(ver) = run_cmd(&OsString::from("sw_vers"), &["-productVersion"]) {
            return format!("{base} ({ver})");
        }
    }
    base.to_string()
}

fn detect_rustc_version() -> String {
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    run_cmd(&rustc, &["--version"]).unwrap_or_else(|| "unknown".to_string())
}

fn detect_git_commit() -> String {
    let git = OsString::from("git");
    let Some(head) = run_cmd(&git, &["rev-parse", "HEAD"]) else {
        return "unknown".to_string();
    };
    match Command::new(&git).args(["status", "--porcelain"]).output() {
        Ok(out) if out.status.success() => {
            let dirty = !String::from_utf8_lossy(&out.stdout).trim().is_empty();
            if dirty {
                format!("{head}-dirty")
            } else {
                head
            }
        }
        _ => head,
    }
}

fn detect_cpu_sha256() -> &'static str {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("sha") {
            "yes"
        } else {
            "no"
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("sha2") {
            "yes"
        } else {
            "no"
        }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        "unknown"
    }
}

fn detect_rustc_target_feature_sha256() -> &'static str {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if cfg!(target_feature = "sha") {
            "enabled"
        } else {
            "not_enabled"
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if cfg!(target_feature = "sha2") {
            "enabled"
        } else {
            "not_enabled"
        }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        "unknown"
    }
}

fn collect_environment() -> EnvironmentInfo {
    let arch = if env::consts::ARCH.is_empty() {
        "unknown".to_string()
    } else {
        env::consts::ARCH.to_string()
    };
    let cores = std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .ok();
    EnvironmentInfo {
        cpu_model: detect_cpu_model(),
        arch,
        cores,
        os: detect_os(),
        rustc_version: detect_rustc_version(),
        git_commit: detect_git_commit(),
        cpu_sha256_instructions: detect_cpu_sha256(),
        rustc_target_feature_sha256: detect_rustc_target_feature_sha256(),
        debug_assertions: cfg!(debug_assertions),
    }
}

fn format_ms(nanos: u128) -> String {
    let micros = (nanos + 500) / 1_000;
    let whole_ms = micros / 1_000;
    let frac_ms = micros % 1_000;
    format!("{whole_ms}.{frac_ms:03}")
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c <= '\u{001f}' => {
                let code = u32::from(c);
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out
}

fn render_text_report(
    env_info: &EnvironmentInfo,
    sig_count: usize,
    quick: bool,
    slow: bool,
    records: &[BenchRecord],
) -> String {
    let mut out = String::new();
    let mode_label = match (quick, slow) {
        (true, false) => "quick smoke test (not valid for 264-signature gate evaluation)",
        (true, true) => {
            "quick smoke test of slow signatures (not valid for 264-signature gate evaluation)"
        }
        (false, false) => {
            "full block of random signatures (scale to the worst case: BENCHMARKS.md)"
        }
        (false, true) => "full block of slow signatures (ground for chain steps; BENCHMARKS.md)",
    };
    let cores_str = env_info
        .cores
        .map_or_else(|| "unknown".to_string(), |n| n.to_string());
    let profile_note = if env_info.debug_assertions {
        "debug_assertions enabled (run with --release for valid timings)"
    } else {
        "debug_assertions disabled"
    };

    let _ = writeln!(out, "SLH-DSA Block Verification Benchmark (issue #65)");
    let _ = writeln!(out, "================================================");
    let _ = writeln!(out, "Mode:                          {mode_label}");
    let _ = writeln!(
        out,
        "Workload:                      {sig_count} distinct (pk, msg, sig) triples per scheme, pure mode, empty ctx, {MSG_LEN}-byte msgs"
    );
    let _ = writeln!(
        out,
        "Sampling:                      {WARMUP_RUNS} warm-up + {MEASURED_RUNS} measured runs per configuration"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Environment");
    let _ = writeln!(out, "-----------");
    let _ = writeln!(out, "CPU model:                     {}", env_info.cpu_model);
    let _ = writeln!(out, "Architecture:                  {}", env_info.arch);
    let _ = writeln!(out, "Core count:                    {cores_str}");
    let _ = writeln!(out, "OS:                            {}", env_info.os);
    let _ = writeln!(
        out,
        "rustc version:                 {}",
        env_info.rustc_version
    );
    let _ = writeln!(
        out,
        "git commit:                    {}",
        env_info.git_commit
    );
    let _ = writeln!(
        out,
        "CPU has SHA-256 instructions:  {}",
        env_info.cpu_sha256_instructions
    );
    let _ = writeln!(
        out,
        "Build SHA-256 instruction use: unknown (block_verify target_feature={} only; dependency codegen/runtime dispatch is not observable in-process)",
        env_info.rustc_target_feature_sha256
    );
    let _ = writeln!(out, "Build profile check:           {profile_note}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<20} {:<14} {:<11} {:>7} {:>12} {:>12} {:>12} {:>17}",
        "Scheme",
        "Implementation",
        "Concurrency",
        "Threads",
        "Median (ms)",
        "Min (ms)",
        "Max (ms)",
        "Invalid-Last-Sig"
    );
    let _ = writeln!(out, "{}", "-".repeat(112));

    for rec in records {
        debug_assert!(rec.all_valid_accepted);
        let invalid_status = if rec.invalid_last_sig_rejected {
            "rejected"
        } else {
            "FAILED"
        };
        let median_ms = format_ms(rec.stats.median_ns);
        let min_ms = format_ms(rec.stats.min_ns);
        let max_ms = format_ms(rec.stats.max_ns);
        let _ = writeln!(
            out,
            "{:<20} {:<14} {:<11} {:>7} {:>12} {:>12} {:>12} {:>17}",
            rec.scheme,
            rec.implementation,
            rec.threads_mode,
            rec.threads,
            median_ms,
            min_ms,
            max_ms,
            invalid_status
        );
    }
    out
}

fn render_json_report(
    env_info: &EnvironmentInfo,
    sig_count: usize,
    quick: bool,
    slow: bool,
    records: &[BenchRecord],
) -> String {
    let mut out = String::new();
    let mode_str = match (quick, slow) {
        (true, false) => "quick",
        (true, true) => "quick_slow",
        (false, false) => "full",
        (false, true) => "full_slow",
    };
    let core_json = env_info
        .cores
        .map_or_else(|| "\"unknown\"".to_string(), |n| n.to_string());

    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"benchmark\": \"slh_dsa_block_verify\",");
    let _ = writeln!(out, "  \"mode\": \"{mode_str}\",");
    let _ = writeln!(out, "  \"signature_count\": {sig_count},");
    let _ = writeln!(out, "  \"message_bytes\": {MSG_LEN},");
    let _ = writeln!(out, "  \"context_bytes\": 0,");
    let _ = writeln!(out, "  \"signing_mode\": \"pure\",");
    let _ = writeln!(out, "  \"warmup_runs\": {WARMUP_RUNS},");
    let _ = writeln!(out, "  \"measured_runs\": {MEASURED_RUNS},");
    let _ = writeln!(out, "  \"environment\": {{");
    let _ = writeln!(
        out,
        "    \"cpu_model\": \"{}\",",
        json_escape(&env_info.cpu_model)
    );
    let _ = writeln!(
        out,
        "    \"architecture\": \"{}\",",
        json_escape(&env_info.arch)
    );
    let _ = writeln!(out, "    \"core_count\": {core_json},");
    let _ = writeln!(out, "    \"os\": \"{}\",", json_escape(&env_info.os));
    let _ = writeln!(
        out,
        "    \"rustc_version\": \"{}\",",
        json_escape(&env_info.rustc_version)
    );
    let _ = writeln!(
        out,
        "    \"git_commit\": \"{}\",",
        json_escape(&env_info.git_commit)
    );
    let _ = writeln!(
        out,
        "    \"cpu_has_sha256_instructions\": \"{}\",",
        json_escape(env_info.cpu_sha256_instructions)
    );
    let _ = writeln!(
        out,
        "    \"rustc_target_feature_sha256\": \"{}\",",
        json_escape(env_info.rustc_target_feature_sha256)
    );
    let _ = writeln!(out, "    \"build_used_sha256_instructions\": \"unknown\",");
    let _ = writeln!(
        out,
        "    \"debug_assertions\": {}",
        env_info.debug_assertions
    );
    let _ = writeln!(out, "  }},");
    let _ = writeln!(out, "  \"results\": [");

    for (idx, rec) in records.iter().enumerate() {
        let trailing = if idx + 1 == records.len() { "" } else { "," };
        let median_ms = format_ms(rec.stats.median_ns);
        let min_ms = format_ms(rec.stats.min_ns);
        let max_ms = format_ms(rec.stats.max_ns);
        let _ = writeln!(out, "    {{");
        let _ = writeln!(out, "      \"scheme\": \"{}\",", json_escape(rec.scheme));
        let _ = writeln!(
            out,
            "      \"implementation\": \"{}\",",
            json_escape(rec.implementation)
        );
        let _ = writeln!(
            out,
            "      \"concurrency\": \"{}\",",
            json_escape(rec.threads_mode)
        );
        let _ = writeln!(out, "      \"threads\": {},", rec.threads);
        let _ = writeln!(
            out,
            "      \"all_valid_accepted\": {},",
            rec.all_valid_accepted
        );
        let _ = writeln!(
            out,
            "      \"invalid_last_signature_rejected\": {},",
            rec.invalid_last_sig_rejected
        );
        let _ = writeln!(out, "      \"median_ms\": {median_ms},");
        let _ = writeln!(out, "      \"min_ms\": {min_ms},");
        let _ = writeln!(out, "      \"max_ms\": {max_ms}");
        let _ = writeln!(out, "    }}{trailing}");
    }

    let _ = writeln!(out, "  ]");
    let _ = writeln!(out, "}}");
    out
}

fn schemes() -> [SchemeOps; 2] {
    [
        SchemeOps {
            name: "SLH-DSA-SHA2-128s",
            scheme_tag: 0x01,
            keygen: sha2_128s::keygen,
            sign_slh: sha2_128s::sign_slh,
            sign_fips: sha2_128s::sign_fips,
            verify_slh: sha2_128s::verify_slh,
            verify_fips: sha2_128s::verify_fips,
        },
        SchemeOps {
            name: "SLH-DSA-SHAKE-128s",
            scheme_tag: 0x02,
            keygen: shake_128s::keygen,
            sign_slh: shake_128s::sign_slh,
            sign_fips: shake_128s::sign_fips,
            verify_slh: shake_128s::verify_slh,
            verify_fips: shake_128s::verify_fips,
        },
    ]
}

fn run_benchmark_suite(sig_count: usize, worker_threads: usize, slow: bool) -> Vec<BenchRecord> {
    let all_schemes = schemes();
    let mut records = Vec::with_capacity(all_schemes.len() * 4);

    for ops in &all_schemes {
        let triples = build_scheme_triples(ops, sig_count, worker_threads, slow);
        let impls: [(&str, VerifyFn); 2] =
            [("slh-dsa", ops.verify_slh), ("fips205", ops.verify_fips)];

        for (impl_name, verify_fn) in impls {
            let rejected =
                assert_invalid_last_signature_rejected(&triples, verify_fn, worker_threads);

            let single_stats = bench_single_thread(&triples, verify_fn, WARMUP_RUNS, MEASURED_RUNS);
            records.push(BenchRecord {
                scheme: ops.name,
                implementation: impl_name,
                threads_mode: "one_thread",
                threads: 1,
                all_valid_accepted: true,
                invalid_last_sig_rejected: rejected,
                stats: single_stats,
            });

            let parallel_stats = bench_all_cores(
                &triples,
                verify_fn,
                worker_threads,
                WARMUP_RUNS,
                MEASURED_RUNS,
            );
            records.push(BenchRecord {
                scheme: ops.name,
                implementation: impl_name,
                threads_mode: "all_cores",
                threads: worker_threads,
                all_valid_accepted: true,
                invalid_last_sig_rejected: rejected,
                stats: parallel_stats,
            });
        }
    }

    records
}

fn main() {
    let opts = match parse_args_from(env::args().skip(1)) {
        Ok(o) => o,
        Err(err) => {
            eprintln!("error: {err}");
            eprintln!("{}", usage());
            process::exit(2);
        }
    };

    if opts.help {
        println!("{}", usage());
        return;
    }

    let env_info = collect_environment();
    let worker_threads = env_info.cores.unwrap_or(1).max(1);
    let sig_count = if opts.quick {
        QUICK_BLOCK_SIGS
    } else {
        FULL_BLOCK_SIGS
    };

    let records = run_benchmark_suite(sig_count, worker_threads, opts.slow);

    let output = if opts.json {
        render_json_report(&env_info, sig_count, opts.quick, opts.slow, &records)
    } else {
        render_text_report(&env_info, sig_count, opts.quick, opts.slow, &records)
    };
    print!("{output}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips205_128s_parameter_sizes() {
        // Source: NIST FIPS 205 (August 2024), Section 11, Table 2:
        // SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s have n = 16,
        // |PK| = 2n = 32 bytes, |SK| = 4n = 64 bytes, |Sig| = 7,856 bytes.
        assert_eq!(SEED_LEN, 16);
        assert_eq!(PK_LEN, 32);
        assert_eq!(SK_LEN, 64);
        assert_eq!(SIG_LEN, 7856);
        // Source: ARCHITECTURE.md section 5 gate 3 / issue #65 worst-case block input cap.
        assert_eq!(FULL_BLOCK_SIGS, 264);
    }

    #[test]
    fn stats_and_formatting_worked_by_hand() {
        // Worked by hand (odd sample count n = 5):
        // Unsorted: [40, 10, 50, 20, 30] ms -> sorted: [10, 20, 30, 40, 50] ms.
        // min = 10 ms, median = index (5 / 2 = 2) = 30 ms, max = 50 ms.
        let odd_samples = [
            Duration::from_millis(40),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_millis(20),
            Duration::from_millis(30),
        ];
        let odd = compute_stats(&odd_samples);
        assert_eq!(odd.min_ns, 10_000_000);
        assert_eq!(odd.median_ns, 30_000_000);
        assert_eq!(odd.max_ns, 50_000_000);
        assert_eq!(format_ms(odd.median_ns), "30.000");

        // Worked by hand (even sample count n = 4):
        // Unsorted: [2_500, 1_000, 4_000, 3_100] us -> sorted: [1_000, 2_500, 3_100, 4_000] us.
        // median = (2_500 + 3_100) / 2 = 5_600 / 2 = 2_800 us = 2,800,000 ns = "2.800" ms.
        let even_samples = [
            Duration::from_micros(2_500),
            Duration::from_micros(1_000),
            Duration::from_micros(4_000),
            Duration::from_micros(3_100),
        ];
        let even = compute_stats(&even_samples);
        assert_eq!(even.min_ns, 1_000_000);
        assert_eq!(even.median_ns, 2_800_000);
        assert_eq!(even.max_ns, 4_000_000);
        assert_eq!(format_ms(even.median_ns), "2.800");

        // Worked by hand (half-microsecond rounding carry across millisecond boundary):
        // (999_600 + 500) / 1_000 = 1_000_100 / 1_000 = 1_000 us -> whole = 1, frac = 0 -> "1.000".
        assert_eq!(format_ms(999_600), "1.000");
    }

    #[test]
    fn json_escape_follows_rfc8259_section7() {
        // Source: IETF RFC 8259 Section 7 (Strings):
        // 0x22 -> \", 0x5C -> \\, 0x0A -> \n, 0x09 -> \t, U+0000 -> \u0000, U+001F -> \u001f.
        let raw = "a\"b\\c\nd\te\u{0000}f\u{001f}";
        assert_eq!(json_escape(raw), "a\\\"b\\\\c\\nd\\te\\u0000f\\u001f");
    }

    #[test]
    #[should_panic(expected = "all-cores iteration 0 failed: 0 valid")]
    fn a_panicking_verifier_ends_the_all_cores_run() {
        fn panics(_: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> bool {
            panic!("verifier panic");
        }
        let triple = Triple {
            pk: [0; PK_LEN],
            msg: [0; MSG_LEN],
            sig: Vec::new(),
        };
        bench_all_cores(&vec![triple; 4], panics, 3, WARMUP_RUNS, MEASURED_RUNS);
    }

    #[test]
    fn cli_argument_parsing() {
        let empty: [&str; 0] = [];
        assert_eq!(
            parse_args_from(empty),
            Ok(CliOptions {
                json: false,
                quick: false,
                slow: false,
                help: false,
            })
        );
        assert_eq!(
            parse_args_from(["--json", "--quick"]),
            Ok(CliOptions {
                json: true,
                quick: true,
                slow: false,
                help: false,
            })
        );
        assert_eq!(
            parse_args_from(["--slow"]),
            Ok(CliOptions {
                json: false,
                quick: false,
                slow: true,
                help: false,
            })
        );
        assert!(parse_args_from(["--unknown-flag"]).is_err());
    }

    #[test]
    fn two_triple_valid_and_invalid_last_sig_contract() {
        // Source: FIPS 205 Algorithm 22 / Algorithm 24 correctness invariant:
        // all 2 valid pure signatures verify to true (valid count = 2), and
        // corrupting the last signature causes block rejection (valid count = 2 - 1 = 1).
        let records = run_benchmark_suite(2, 2, false);
        assert_eq!(records.len(), 8);
        for rec in &records {
            assert!(rec.all_valid_accepted);
            assert!(rec.invalid_last_sig_rejected);
        }
    }

    #[test]
    fn slow_signatures_are_valid_and_the_last_can_be_rejected() {
        // Both crates must accept the ground signatures and reject the block
        // once its last signature is corrupted, as for random signatures.
        let records = run_benchmark_suite(2, 2, true);
        assert_eq!(records.len(), 8);
        for rec in &records {
            assert!(rec.all_valid_accepted);
            assert!(rec.invalid_last_sig_rejected);
        }
    }
}
