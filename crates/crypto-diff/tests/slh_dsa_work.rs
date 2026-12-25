//! How much hashing SLH-DSA-128s verification takes, for the 264-signature
//! block benchmark (#65, `BENCHMARKS.md`).
//!
//! Verification time is almost all hashing, and most of the hashing is the
//! WOTS+ chains: Algorithm 5 runs `w - 1 - digit` steps on each of the 35
//! chains of each of the 7 layers, so a layer whose digits are small costs the
//! most. The other hash calls are the same for every signature. The benchmark
//! verifies random signatures, which do far less than the worst case. These
//! tests pin the worst case and the average from the parameters by hand-worked
//! arithmetic, and check the average against the chain steps of real
//! signatures from both crates, counted by the model in `support/slh_model.rs`.
//!
//! The last tests hold `BENCHMARKS.md` to the same functions (#582): every
//! number in its two sections on the cost of a signature is either formatted
//! here from the computation or listed here as a plain fact. In the two sections
//! on the sandbox runs, the text is checked the same way and the derived table
//! columns are recomputed; measured times and thread counts are taken as
//! printed. The other sections are not checked, and a new heading fails until
//! it is listed in `benchmarks_md_has_no_unlisted_heading`.

use crypto_diff::slh_dsa::{sha2_128s, shake_128s};

#[path = "support/slh_model.rs"]
mod model;
use model::{Set, LEN1, LGW, W};

/// The chain steps of the three checksum chains for a layer whose 32 message
/// chains take `msg_steps` steps (FIPS 205 Algorithm 7 steps 1 to 7). The
/// checksum is the sum of `w - 1 - digit`, which is `msg_steps` itself,
/// shifted left by 4 bits and split into base-16 digits, of which the first
/// three are signed.
fn checksum_steps(msg_steps: u32) -> u32 {
    let csum = msg_steps << ((8 - (3 * LGW) % 8) % 8);
    [12, 8, 4]
        .iter()
        .map(|shift| W as u32 - 1 - ((csum >> shift) & 0xf))
        .sum()
}

/// Every value of `msg_steps` from 0 to 32 * 15 occurs for some digest.
fn max_layer_steps() -> u32 {
    (0..=(LEN1 as u32 * 15))
        .map(|s| s + checksum_steps(s))
        .max()
        .unwrap()
}

/// The exact distribution of one layer's chain steps when its 32 message
/// digits are uniform and independent: entry `s` is the chance that the layer
/// takes `s` steps, message and checksum chains together.
fn layer_dist() -> Vec<f64> {
    let mut msg = vec![1.0f64];
    for _ in 0..LEN1 {
        let mut next = vec![0.0; msg.len() + 15];
        for (s, p) in msg.iter().enumerate() {
            for d in 0..16 {
                next[s + d] += p / 16.0;
            }
        }
        msg = next;
    }
    let mut layer = vec![0.0; max_layer_steps() as usize + 1];
    for (s, p) in msg.iter().enumerate() {
        layer[(s as u32 + checksum_steps(s as u32)) as usize] += p;
    }
    layer
}

/// The mean chain steps of one layer.
fn mean_layer_steps() -> f64 {
    layer_dist()
        .iter()
        .enumerate()
        .map(|(s, p)| p * s as f64)
        .sum()
}

/// The expected chain steps of the slowest of `tries` independent layers,
/// and its median: what `Signer::sign_slow` gets by trying `tries` siblings.
fn best_of_layer_steps(tries: u32) -> (f64, u32) {
    let mut cdf = 0.0f64;
    let mut mean = 0.0;
    let mut median = None;
    for (s, p) in layer_dist().iter().enumerate() {
        let below = cdf.powf(f64::from(tries));
        cdf += p;
        let upto = cdf.min(1.0).powf(f64::from(tries));
        mean += (upto - below) * s as f64;
        if median.is_none() && upto >= 0.5 {
            median = Some(s as u32);
        }
    }
    (mean, median.unwrap())
}

/// SHA-256 compressions to verify one SHA2-128s signature with a 32-byte
/// message and empty context, with the `PK.seed` block precomputed (one
/// compression per key, not counted). F and H fit one block after it: 22-byte
/// address plus 16 or 32 bytes. T_len hashes 22 + 35 * 16 = 582 bytes (10
/// blocks with padding), T_k 22 + 14 * 16 = 246 (4 blocks). H_msg is
/// MGF1-SHA-256 of SHA-256(R || PK.seed || PK.root || M'): 2 compressions for
/// the 82-byte inner input and 2 for the one MGF1 block (68 bytes).
///
/// fips205 0.5.0 does not precompute that block: it hashes `PK.seed` again in
/// every F, H and T_l call, so each of the 253 calls outside the chains and
/// each chain step costs one compression more (7,716 in the worst case, 4,316
/// on average, ratio 1.788). slh-dsa 0.2.0 precomputes it.
fn sha2_compressions(layer_steps: u32) -> u32 {
    let h_msg = 2 + 2;
    let fors = 14 + 14 * 12 + 4;
    let layer = 10 + 9; // T_len, then 9 H up the XMSS tree
    h_msg + fors + 7 * layer + layer_steps
}

/// Keccak-f permutations to verify one SHAKE-128s signature (rate 136 bytes,
/// at least one padding byte). F and H: 16 + 32 + 16 or 32 bytes, 1 each.
/// T_len: 16 + 32 + 560 = 608 bytes, 5. T_k: 16 + 32 + 224 = 272 bytes, 3.
/// H_msg: 16 + 16 + 16 + 34 = 82 bytes in, 30 out, 1.
fn shake_permutations(layer_steps: u32) -> u32 {
    let h_msg = 1;
    let fors = 14 + 14 * 12 + 3;
    let layer = 5 + 9;
    h_msg + fors + 7 * layer + layer_steps
}

#[test]
fn worst_and_mean_work_from_the_parameters() {
    // All 32 message digits 0 gives 480 steps, and its checksum 480 << 4 =
    // 0x1E00 signs the digits 1, 14, 0: 14 + 1 + 15 = 30 more. No digest does
    // more than 510 in a layer.
    assert_eq!(checksum_steps(480), 30);
    assert_eq!(max_layer_steps(), 510);
    assert_eq!(sha2_compressions(7 * 510), 3893);
    assert_eq!(shake_permutations(7 * 510), 3854);

    let mean = mean_layer_steps();
    assert!((mean - 267.12).abs() < 0.01, "mean {mean}");
    let sha2_mean = f64::from(sha2_compressions(0)) + 7.0 * mean;
    let shake_mean = f64::from(shake_permutations(0)) + 7.0 * mean;
    // The figures BENCHMARKS.md scales the measured times by.
    assert_eq!(format!("{sha2_mean:.0} {shake_mean:.0}"), "2193 2154");
    assert_eq!(
        format!("{:.3} {:.3}", 3893.0 / sha2_mean, 3854.0 / shake_mean),
        "1.775 1.789"
    );

    // fips205 SHA2 pays one compression more per call outside the chains
    // (253) and per chain step.
    let fips_sha2 = |steps: f64| f64::from(sha2_compressions(0) + 253) + 2.0 * steps;
    let fips_mean = fips_sha2(7.0 * mean);
    assert_eq!(fips_sha2(7.0 * 510.0), 7716.0);
    assert_eq!(
        format!("{fips_mean:.0} {:.3}", 7716.0 / fips_mean),
        "4316 1.788"
    );

    // Slow signatures (BENCHMARKS.md): the expected and median steps of the
    // best of 2^k layers, and the work of a signature whose 7 layers each
    // take the expected best of 2^16.
    let best: Vec<String> = [12, 16, 20, 24]
        .iter()
        .map(|k| {
            let (e, m) = best_of_layer_steps(1 << k);
            format!("{e:.1}/{m}")
        })
        .collect();
    assert_eq!(best.join(" "), "365.0/360 379.8/375 392.7/390 405.2/405");
    let (slow, _) = best_of_layer_steps(1 << 16);
    let slow_sha2 = f64::from(sha2_compressions(0)) + 7.0 * slow;
    let slow_shake = f64::from(shake_permutations(0)) + 7.0 * slow;
    let slow_fips = fips_sha2(7.0 * slow);
    assert_eq!(
        format!("{slow_sha2:.0} {slow_shake:.0} {slow_fips:.0}"),
        "2981 2942 5893"
    );
    assert_eq!(
        format!(
            "{:.2} {:.2} {:.2}",
            slow_sha2 / sha2_mean,
            slow_shake / shake_mean,
            slow_fips / fips_mean
        ),
        "1.36 1.37 1.37"
    );
    assert_eq!(
        format!(
            "{:.2} {:.2} {:.2}",
            3893.0 / slow_sha2,
            3854.0 / slow_shake,
            7716.0 / slow_fips
        ),
        "1.31 1.31 1.31"
    );
}

#[test]
fn real_signatures_do_about_the_mean_work() {
    let count = 6u8;
    for set in [Set::Sha2, Set::Shake] {
        let mut total = 0u32;
        for i in 0..count {
            let seed = [i ^ set.scheme_id(); 16];
            let msg = [0x5a ^ i; 32];
            let mprime = [&[0u8, 0][..], &msg].concat();
            let (pk, sig) = match set {
                Set::Sha2 => {
                    let (pk, sk) = sha2_128s::keygen(&seed, &[1; 16], &[2; 16]);
                    (pk, sha2_128s::sign_slh(&sk, &msg, b"", None))
                }
                Set::Shake => {
                    let (pk, sk) = shake_128s::keygen(&seed, &[1; 16], &[2; 16]);
                    (pk, shake_128s::sign_slh(&sk, &msg, b"", None))
                }
            };
            let ((ok, steps), work) =
                model::hash_work(|| model::wots_steps(set, &pk, &mprime, &sig));
            assert!(ok, "the model rejects a crate signature");
            total += steps;
            // The model counts the steps as its chains run, and the hash work
            // from the lengths of the inputs it hashes. Each layer's steps
            // must split as the checksum rule says, and the work must be what
            // the hand count above gives for those steps.
            for layer in model::layer_steps(set, &pk, &mprime, &sig) {
                assert_eq!(layer.chain, layer.message + checksum_steps(layer.message));
                assert!(layer.chain <= max_layer_steps());
            }
            let expected = match set {
                Set::Sha2 => sha2_compressions(steps),
                Set::Shake => shake_permutations(steps),
            };
            assert_eq!(work, u64::from(expected), "{set:?}");
        }
        // 42 layers; one layer's steps have a standard deviation near 26, so
        // the mean of 42 is within 25 of 267.12 except with odds far below
        // one in a million. The signatures are deterministic, so the test is too.
        let mean = f64::from(total) / f64::from(7 * u32::from(count));
        assert!((mean - mean_layer_steps()).abs() < 25.0, "{set:?}: {mean}");
    }
}

/// The smallest chain steps of the 7 layers of a signature, and their total.
fn layer_steps(set: Set, pk: &[u8], mprime: &[u8], sig: &[u8]) -> (u32, u32) {
    let (ok, total) = model::wots_steps(set, pk, mprime, sig);
    assert!(ok, "the model rejects the signature");
    let min = model::layer_steps(set, pk, mprime, sig)
        .into_iter()
        .map(|l| l.chain)
        .min()
        .unwrap();
    (min, total)
}

/// What `a_key_holder_can_make_slow_signatures` tries and requires.
const TEST_TRIES_LOG2: u32 = 12;
const TEST_MIN_LAYER_STEPS: u32 = 330;

#[test]
fn a_key_holder_can_make_slow_signatures() {
    // 2^12 tries per layer: the best of 4,096 layers takes 365 steps on
    // average, median 360 (`best_of_layer_steps`); a random layer averages 267.
    let tries = 1 << TEST_TRIES_LOG2;
    for set in [Set::Sha2, Set::Shake] {
        let b = set.scheme_id();
        let signer = model::Signer::new(set, [0x11 ^ b; 16], [0x22 ^ b; 16]);
        let top = signer.top_tree();
        let pk = signer.pk();
        for i in 0..3u8 {
            let msg = [0xa5 ^ i; 32];
            let mprime = [&[0u8, 0][..], &msg].concat();
            let sig = signer.sign_slow(&mprime, &[i; 16], tries, &top);
            let (slh, fips) = match set {
                Set::Sha2 => (
                    sha2_128s::verify_slh(&pk, &msg, b"", &sig),
                    sha2_128s::verify_fips(&pk, &msg, b"", &sig),
                ),
                Set::Shake => (
                    shake_128s::verify_slh(&pk, &msg, b"", &sig),
                    shake_128s::verify_fips(&pk, &msg, b"", &sig),
                ),
            };
            assert!(slh && fips, "{set:?}: a crate rejects a slow signature");
            let (min, total) = layer_steps(set, &pk, &mprime, &sig);
            assert!(
                min >= TEST_MIN_LAYER_STEPS,
                "{set:?}: a layer took only {min} steps"
            );
            assert!(total >= 7 * 350, "{set:?}: {total} steps");
        }
    }
}

const BENCHMARKS: &str = include_str!("../BENCHMARKS.md");

/// Names that hold digits. They are dropped before looking for stray numbers.
const NAMES: [&str; 7] = [
    "SHA2-128s",
    "SHAKE-128s",
    "SHA-256",
    "SHA2",
    "fips205",
    "WOTS+",
    "`x86_64` and `ARM64`",
];

/// The text under a heading, up to the next heading of any level.
fn section<'a>(doc: &'a str, heading: &str) -> &'a str {
    let (_, rest) = doc
        .split_once(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("BENCHMARKS.md has no heading {heading:?}"));
    rest.split_once("\n#").map_or(rest, |(text, _)| text)
}

/// Checks that `text` holds every phrase, and no digit outside the phrases and
/// `NAMES`. So a figure that changes fails, and so does a new figure that
/// nobody added here.
fn check_numbers(text: &str, phrases: &[String]) -> Result<(), String> {
    let mut left = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for phrase in phrases {
        if !left.contains(phrase.as_str()) {
            return Err(format!("BENCHMARKS.md should say {phrase:?}"));
        }
        left = left.replacen(phrase.as_str(), "~", 1);
    }
    for name in NAMES {
        left = left.replace(name, "~");
    }
    match left.find(|c: char| c.is_ascii_digit()) {
        None => Ok(()),
        Some(at) => {
            let near: String = left[at..].chars().take(40).collect();
            Err(format!(
                "BENCHMARKS.md has a number no test checks, at {near:?}: compute it in \
                 tests/slh_dsa_work.rs, or list it there as a fact"
            ))
        }
    }
}

/// `12345.6` as `12,346`.
fn thousands(x: f64) -> String {
    let n = x.round() as u64;
    match n / 1000 {
        0 => n.to_string(),
        k => format!("{k},{:03}", n % 1000),
    }
}

/// One verifier's hash calls per signature, for given chain steps per layer.
struct Cost(fn(f64) -> f64);

const SHA2: Cost = Cost(|steps| f64::from(sha2_compressions(0)) + 7.0 * steps);
const SHAKE: Cost = Cost(|steps| f64::from(shake_permutations(0)) + 7.0 * steps);
/// fips205 on SHA2: see `sha2_compressions`.
const FIPS_SHA2: Cost = Cost(|steps| f64::from(sha2_compressions(0) + 253) + 14.0 * steps);

impl Cost {
    /// Of a `SCHEME / implementation` cell of the sandbox tables.
    fn of(cell: &str) -> Cost {
        match cell {
            "SHA2-128s / slh-dsa" => SHA2,
            "SHA2-128s / fips205" => FIPS_SHA2,
            "SHAKE-128s / slh-dsa" | "SHAKE-128s / fips205" => SHAKE,
            _ => panic!("unknown configuration {cell:?}"),
        }
    }
    fn worst(&self) -> f64 {
        self.0(f64::from(max_layer_steps()))
    }
    fn mean(&self) -> f64 {
        self.0(mean_layer_steps())
    }
    fn slow(&self) -> f64 {
        self.0(best_of_layer_steps(1 << slow_tries_log2()).0)
    }
}

/// The value of a constant of `examples/block_verify.rs`, as it is written.
fn example_const(name: &str) -> &'static str {
    let source = include_str!("../examples/block_verify.rs");
    let (_, rest) = source.split_once(&format!("\nconst {name}: ")).unwrap();
    let (_, value) = rest.split_once(" = ").unwrap();
    value.split_once(';').unwrap().0
}

fn block_sigs() -> usize {
    example_const("FULL_BLOCK_SIGS").parse().unwrap()
}

fn slow_tries_log2() -> u32 {
    let shift = example_const("SLOW_TRIES").strip_prefix("1 << ").unwrap();
    shift.parse().unwrap()
}

/// The exact version `Cargo.toml` pins for a crate.
fn pinned(name: &str) -> &'static str {
    let (_, rest) = include_str!("../Cargo.toml")
        .split_once(&format!("\n{name} = "))
        .unwrap();
    let (_, rest) = rest.split_once("\"=").unwrap();
    rest.split_once('"').unwrap().0
}

fn random_section_phrases() -> Vec<String> {
    let row = |name: &str, unit: &str, c: Cost| {
        format!(
            "| `{name}`, {unit} | {} | {} | {:.3} |",
            thousands(c.worst()),
            thousands(c.mean()),
            c.worst() / c.mean()
        )
    };
    let (sigs, layers, chains) = (block_sigs(), model::D, model::LEN);
    vec![
        format!("each of the {chains} chains in each of the {layers} layers"),
        format!("runs `{} - digit` steps", W - 1),
        format!(
            "at most {} steps and {:.2} on average",
            max_layer_steps(),
            mean_layer_steps()
        ),
        row("SLH-DSA-SHA2-128s", "SHA-256 compressions", SHA2),
        row("SLH-DSA-SHAKE-128s", "Keccak-f permutations", SHAKE),
        "the 64-byte `PK.seed` block".into(),
        format!("slh-dsa {} does", pinned("slh-dsa")),
        format!("fips205 {} hashes it again", pinned("fips205")),
        format!(
            "{} compressions in the worst case and {} on average, a ratio of {:.3}",
            thousands(FIPS_SHA2.worst()),
            thousands(FIPS_SHA2.mean()),
            FIPS_SHA2.worst() / FIPS_SHA2.mean()
        ),
        format!("authentication paths of layers 0 to {}", layers - 2),
        format!("about `{layers} * tries` hashes, not `tries^{layers}`"),
        format!(
            "The {sigs} signatures in a run hold {} layers ({} chains)",
            thousands((sigs * layers) as f64),
            thousands((sigs * layers * chains) as f64)
        ),
    ]
}

fn slow_section_phrases() -> Vec<String> {
    let (sigs, k) = (block_sigs(), slow_tries_log2());
    let (mean, median) = best_of_layer_steps(1 << k);
    let times = |c: &Cost| format!("{:.2}", c.slow() / c.mean());
    let share = |c: &Cost| format!("{:.0}%", 100.0 * c.slow() / c.worst());
    let better = |k: u32| {
        let (steps, _) = best_of_layer_steps(1 << k);
        (steps, thousands(SHA2.0(steps)))
    };
    let ((steps20, work20), (steps24, work24)) = (better(20), better(24));
    vec![
        format!("verifies {sigs} signatures"),
        format!("trying 2^{k} siblings per layer"),
        // To the nearest ten: the exact expectation is 379.8.
        format!(
            "about {:.0} chain steps on average (median {median})",
            (mean / 10.0).round() * 10.0
        ),
        format!(
            "{} SHA-256 compressions or {} Keccak-f permutations per signature, \
             {} or {} times a random signature and {} or {} of the worst case",
            thousands(SHA2.slow()),
            thousands(SHAKE.slow()),
            times(&SHA2),
            times(&SHAKE),
            share(&SHA2),
            share(&SHAKE)
        ),
        format!(
            "{} compressions, {} times random and {} of its worst case",
            thousands(FIPS_SHA2.slow()),
            times(&FIPS_SHA2),
            share(&FIPS_SHA2)
        ),
        // Measured on the sandbox VM.
        format!(
            "Making the {sigs} signatures takes about a minute on 4 cores; \
             each signature costs about 0.3 s and each key 0.1 s"
        ),
        format!("at least {TEST_MIN_LAYER_STEPS} steps with 2^{TEST_TRIES_LOG2} tries"),
        format!(
            "best of 2^20 layers takes about {steps20:.0} steps on average \
             ({work20} compressions), of 2^24 about {steps24:.0} ({work24})"
        ),
        format!(
            "A layer of {} needs all {LEN1} message digits 0, a chance of 2^-{} per try",
            max_layer_steps(),
            LEN1 * LGW
        ),
    ]
}

#[test]
fn benchmarks_md_states_the_computed_work() {
    for (heading, phrases) in [
        (
            "## Random Signatures Are Not the Worst Case",
            random_section_phrases(),
        ),
        ("## Slow Signatures", slow_section_phrases()),
    ] {
        let text = section(BENCHMARKS, heading);
        check_numbers(text, &phrases).unwrap();

        // The check itself: no digit of the section can change unnoticed, and
        // no new number can be added.
        for (at, digit) in text.char_indices().filter(|(_, c)| c.is_ascii_digit()) {
            let other = if digit == '9' { "8" } else { "9" };
            let edited = [&text[..at], other, &text[at + 1..]].concat();
            // A changed name, such as SHA-256, leaves digits behind too.
            assert!(
                check_numbers(&edited, &phrases).is_err(),
                "{heading}: changing the digit at byte {at} goes unnoticed"
            );
        }
        assert!(check_numbers(&format!("{text} 42"), &phrases).is_err());
    }
}

/// The rows of a section's table, without its two header lines, and the rest
/// of the section.
fn split_table(text: &str) -> (Vec<Vec<&str>>, String) {
    let (table, prose): (Vec<&str>, Vec<&str>) = text.lines().partition(|l| l.starts_with('|'));
    let rows = table[2..]
        .iter()
        .map(|l| l.trim_matches('|').split('|').map(str::trim).collect())
        .collect();
    (rows, prose.join("\n"))
}

/// The number a table cell starts with; `(max ...)` may follow it.
fn ms(cell: &str) -> f64 {
    cell.split(' ').next().unwrap().parse().unwrap()
}

/// The timings are measured. What the tables and the text derive from them is
/// checked here from the printed timings.
#[test]
fn benchmarks_md_scales_the_sandbox_timings_right() {
    let limit = 500.0;
    let text = section(BENCHMARKS, "## Sandbox Runs (Not the Gate)");
    let (rows, prose) = split_table(text);
    assert_eq!(rows.len(), 8);
    let mut slh_one_thread_max = 0.0f64;
    let mut over = Vec::new();
    for row in &rows {
        let cost = Cost::of(row[0]);
        // The ratio as the table above prints it, to three decimals.
        let ratio = (1000.0 * cost.worst() / cost.mean()).round() / 1000.0;
        let scaled = |cell| ms(cell) * ratio;
        let (one, two) = (scaled(row[2]), scaled(row[3]));
        assert_eq!(row[4], format!("{one:.0} / {two:.0}"), "{row:?}");
        assert!(ms(row[2]).max(ms(row[3])) < limit, "{row:?}");
        if row[0].ends_with("slh-dsa") && row[1] == "1" {
            slh_one_thread_max = slh_one_thread_max.max(one).max(two);
        }
        if one.max(two) >= limit {
            over.push((row[0], row[1], one.min(two), one.max(two)));
        }
    }
    // The text names one configuration whose worst case passes the limit.
    let [("SHAKE-128s / fips205", "1", low, high)] = over[..] else {
        panic!("worst-case estimates of 500 ms or more: {over:?}");
    };
    let phrases = [
        "on 2026-12-23, at commit `b57f7ef` (#434)".into(),
        "`Intel(R) Xeon(R) Processor @ 2.30GHz`, 4 vCPUs".into(),
        "Ubuntu 24.04, rustc 1.97.0".into(),
        format!(
            "Median of {} runs, in ms, for {} random signatures",
            example_const("MEASURED_RUNS"),
            block_sigs()
        ),
        "in under 500 ms in median".into(),
        "on one thread took 630 ms in run 1".into(),
        format!("about {low:.0} to {high:.0} ms"),
        "stays under 500 ms on one thread".into(),
        format!("at most about {slh_one_thread_max:.0} ms"),
    ];
    check_numbers(&prose, &phrases).unwrap();
    let shake_fips = rows
        .iter()
        .find(|r| r[..2] == ["SHAKE-128s / fips205", "1"]);
    assert_eq!(shake_fips.unwrap()[2], "415.0 (max 630.3)");

    let text = section(BENCHMARKS, "### Slow blocks on the same VM");
    let tries = format!("| Slow (2^{} tries) |", slow_tries_log2());
    assert!(text.contains(&tries), "the table header should say {tries}");
    let (rows, prose) = split_table(text);
    assert_eq!(rows.len(), 8);
    for row in &rows {
        let cost = Cost::of(row[0]);
        let (random, slow, ratio) = (ms(row[2]), ms(row[3]), ms(row[4]));
        // The ratio was taken before the times were rounded to 0.1 ms.
        let low = (slow - 0.05) / (random + 0.05) - 0.005;
        let high = (slow + 0.05) / (random - 0.05) + 0.005;
        assert!((low..=high).contains(&ratio), "{row:?}");
        let worst = slow * cost.worst() / cost.slow();
        assert_eq!(row[5], format!("{worst:.0}"), "{row:?}");
        let fips_shake = row[0] == "SHAKE-128s / fips205";
        if row[1] == "1" {
            let off = (slow / random - cost.slow() / cost.mean()).abs();
            assert_eq!(off > 0.03, fips_shake, "{row:?}: {off}");
        }
        assert_eq!(slow > limit, fips_shake && row[1] == "1", "{row:?}");
    }
    let to_worst = format!("{:.2}", SHA2.worst() / SHA2.slow());
    for c in [SHAKE, FIPS_SHA2] {
        assert_eq!(format!("{:.2}", c.worst() / c.slow()), to_worst);
        assert_eq!(
            format!("{:.2}", c.slow() / c.mean()),
            format!("{:.2}", SHAKE.slow() / SHAKE.mean())
        );
    }
    let phrases = [
        "straight after it, 2026-12-23".into(),
        format!("median of {}, ms", example_const("MEASURED_RUNS")),
        format!(
            "within 0.03 of the predicted {:.2} (SHA2 with slh-dsa) and {:.2} (fips205 SHA2, SHAKE)",
            SHA2.slow() / SHA2.mean(),
            SHAKE.slow() / SHAKE.mean()
        ),
        "past 500 ms on this VM".into(),
        format!("({to_worst} for each scheme"),
    ];
    check_numbers(&prose, &phrases).unwrap();
}

/// Every heading of `BENCHMARKS.md`, and whether a test here checks the
/// numbers under it. A new heading fails until it is listed.
#[test]
fn benchmarks_md_has_no_unlisted_heading() {
    const HEADINGS: [(&str, bool); 13] = [
        (
            "# SLH-DSA 264-Signature Block Verification Benchmark",
            false,
        ),
        ("## What Is Measured", false),
        ("## How to Run", false),
        (
            "### Default human-readable text output (264 signatures)",
            false,
        ),
        ("### Machine-readable JSON output (264 signatures)", false),
        ("### Fast smoke test (`--quick`, 8 signatures)", false),
        (
            "### Hardware SHA-256 Caveat (`+sha` / `-sha` and `+sha2` / `-sha2`)",
            false,
        ),
        ("## Random Signatures Are Not the Worst Case", true),
        ("## Slow Signatures", true),
        ("## How to Read Results Against the 500 ms Limit", false),
        ("## Results Table", false),
        ("## Sandbox Runs (Not the Gate)", true),
        ("### Slow blocks on the same VM", true),
    ];
    let found: Vec<&str> = BENCHMARKS.lines().filter(|l| l.starts_with('#')).collect();
    let listed = HEADINGS.map(|(heading, _checked)| heading);
    assert_eq!(
        found, listed,
        "check the numbers of a new section here, or list it as unchecked"
    );
}
