//! Simulates the Verilog in `rtl/` and compares it with the CPU reference and the locked vectors.
//! Ignored by default, because it needs two open simulators, Icarus Verilog and Verilator:
//!
//!     cargo test --release -p pow-fpga -- --ignored
//!
//! It hashes a fixed, small number of headers and is safe on a hosted machine.

use core_types::asert::expand;
use pow_fpga::{check, Link, Port};
use pow_gpu::{pow_context, pow_hash_at, HEADER_BYTES};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// The rows exported from `lean/consensus-rules/ConsensusRules/ChainSpec.lean`.
const CHAIN_VECTORS: &str = include_str!("../../../vectors/chain_vectors.json");

const RTL: [&str; 8] = [
    "blake3_g",
    "blake3_compress",
    "keccak_f1600",
    "pow_hash",
    "meets_target",
    "pow_core",
    "pow_miner",
    "pow_uart",
];

/// Two simulators written independently. Icarus also models unknown values, so it would show a
/// result that depends on a register nobody has set.
#[derive(Clone, Copy, Debug)]
enum Simulator {
    Icarus,
    Verilator,
}
use Simulator::{Icarus, Verilator};

/// One built testbench.
struct Bench {
    simulator: Simulator,
    dir: PathBuf,
    program: PathBuf,
}

fn run(command: &mut Command) {
    let output = command
        .output()
        .unwrap_or_else(|e| panic!("cannot start {command:?}: {e}"));
    assert!(
        output.status.success(),
        "{command:?} failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn rtl_files() -> Vec<PathBuf> {
    let rtl = Path::new(env!("CARGO_MANIFEST_DIR")).join("rtl");
    let files: Vec<PathBuf> = RTL.iter().map(|f| rtl.join(format!("{f}.v"))).collect();
    let on_disk = std::fs::read_dir(&rtl).expect("rtl/ exists").count();
    assert_eq!(files.len(), on_disk, "RTL must list every file in rtl/");
    files
}

/// The AXKU5 wrapper, and stand-ins for the cells of the chip that it uses.
fn board_files() -> [PathBuf; 2] {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    ["boards/axku5/axku5.v", "sim/xilinx_cells.v"].map(|f| root.join(f))
}

/// `name` keeps the build directories of tests that run at the same time apart.
fn build(simulator: Simulator, top: &str, parameters: &[(&str, u64)], name: &str) -> Bench {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{simulator:?}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a build directory");
    let bench = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("sim/{top}.v"));
    let program = dir.join(top);
    match simulator {
        Icarus => {
            let mut command = Command::new("iverilog");
            command.args(["-g2005", "-Wall", "-s", top, "-o"]);
            command.arg(&program);
            for (key, value) in parameters {
                command.arg(format!("-P{top}.{key}={value}"));
            }
            run(command.args(rtl_files()).args(board_files()).arg(bench));
        }
        Verilator => {
            let mut command = Command::new("verilator");
            command.args([
                "--binary",
                "--timing",
                "-j",
                "0",
                "--top-module",
                top,
                "--Mdir",
            ]);
            command.arg(&dir).arg("-o").arg(&program);
            for (key, value) in parameters {
                command.arg(format!("-G{key}={value}"));
            }
            run(command.args(rtl_files()).args(board_files()).arg(bench));
        }
    }
    Bench {
        simulator,
        dir,
        program,
    }
}

impl Bench {
    fn simulate(&self, input: &str) -> Vec<String> {
        let (input_path, output_path) = (self.dir.join("in.txt"), self.dir.join("out.txt"));
        std::fs::write(&input_path, input).expect("the input is written");
        let _ = std::fs::remove_file(&output_path);
        let mut command = match self.simulator {
            Icarus => Command::new("vvp"),
            Verilator => Command::new(&self.program),
        };
        if let Icarus = self.simulator {
            command.arg("-N").arg(&self.program);
        }
        run(command
            .arg(format!("+in={}", input_path.display()))
            .arg(format!("+out={}", output_path.display())));
        let output = std::fs::read_to_string(&output_path).expect("the testbench wrote its output");
        output.lines().map(str::to_owned).collect()
    }
}

/// A big-endian number, as the testbenches read digests and targets.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A bus whose byte i is bits 8i + 7..8i: written as a number, its last byte comes first.
fn bus(bytes: &[u8]) -> String {
    bytes.iter().rev().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64, "{text}");
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

/// Header `seed` 0 is the bytes 0, 1, 2, ...; the others are BLAKE3 output, so every bit varies.
fn sample_header(seed: u8) -> Vec<u8> {
    if seed == 0 {
        return (0..HEADER_BYTES as u8).collect();
    }
    let mut header = vec![0u8; HEADER_BYTES];
    for (i, chunk) in header.chunks_mut(32).enumerate() {
        chunk.copy_from_slice(&blake3::hash(&[seed, i as u8]).as_bytes()[..chunk.len()]);
    }
    header
}

/// `pow_hash.v` against the CPU, bit for bit, with a new counter in every clock.
fn check_digests(simulator: Simulator, per_header: u64, headers: u8) {
    let bench = build(simulator, "tb_hash", &[], "digests");
    // The first header and counter are those of the known answer below. Then counters that carry
    // into the high word and wrap at 2^64, and headers in which every bit varies.
    let known = u64::from_le_bytes([24, 25, 26, 27, 28, 29, 30, 31]);
    let mut runs = vec![
        (0u8, known),
        (1, u64::from(u32::MAX) - per_header / 2),
        (2, 0x0123_4567_89ab_cdef),
        (3, u64::MAX - per_header / 2),
    ];
    runs.extend((4..headers).map(|seed| (seed, u64::from(seed) << 56 | 0xffff_fff0)));
    let count = |seed: u8| if seed < 4 { per_header } else { 32 };

    let mut input = String::new();
    let mut want = Vec::new();
    for (seed, first) in runs {
        let header = sample_header(seed);
        let context = bus(&pow_context(&header));
        input += &format!(
            "{} {context} {first:016x} {:x}\n",
            bus(&header),
            count(seed)
        );
        want.extend((0..count(seed)).map(|i| hex(&pow_hash_at(&header, first.wrapping_add(i)))));
    }
    let got = bench.simulate(&input);
    // From a Python program outside this repository, see hardware/gpu/tests/reference.rs.
    assert_eq!(
        got[0], "4c62e238ff38d443c3ac21278e21c8b141ae46fb5f157fbd4b3327b0018f6936",
        "known answer, {simulator:?}"
    );
    assert_eq!(got.len(), want.len());
    for (i, (got, want)) in got.iter().zip(&want).enumerate() {
        assert_eq!(got, want, "hash {i}, {simulator:?}");
    }
}

#[test]
#[ignore = "needs Icarus Verilog"]
fn digests_match_the_cpu_in_icarus() {
    check_digests(Icarus, 64, 8);
}

#[test]
#[ignore = "needs Verilator"]
fn digests_match_the_cpu_in_verilator() {
    check_digests(Verilator, 16_384, 36);
}

/// `meets_target.v` against every `pow` row of the locked vectors, where `valid` is
/// `digest <= expand(n_bits)`, and against pairs that differ in one byte while every less
/// significant byte says the opposite.
#[test]
#[ignore = "needs Icarus Verilog and Verilator"]
fn comparison_matches_chain_spec() {
    let doc: serde_json::Value = serde_json::from_str(CHAIN_VECTORS).expect("JSON");
    assert_eq!(doc["schema"], "chain_vectors/v1");
    let mut rows: Vec<([u8; 32], [u8; 32], bool)> = Vec::new();
    for row in doc["pow"].as_array().expect("pow rows") {
        let n_bits = u32::try_from(row["n_bits"].as_u64().expect("n_bits")).expect("32 bits");
        rows.push((
            unhex(row["digest"].as_str().expect("digest")),
            expand(n_bits).expect("a canonical n_bits").to_be_bytes(),
            row["valid"].as_bool().expect("verdict"),
        ));
    }
    assert_eq!(rows.len(), 99, "pow rows");
    assert!(rows.iter().any(|r| r.2) && rows.iter().any(|r| !r.2));

    rows.push(([0x80; 32], [0x80; 32], true));
    for i in 0..32 {
        let (mut low, mut high) = ([0x80; 32], [0x80; 32]);
        low[i] = 0x7f;
        low[i + 1..].fill(0xff);
        high[i + 1..].fill(0x00);
        rows.extend([(low, high, true), (high, low, false)]);
    }

    let input: String = rows
        .iter()
        .map(|(digest, target, _)| format!("{} {}\n", hex(digest), hex(target)))
        .collect();
    let want: Vec<&str> = rows.iter().map(|r| if r.2 { "1" } else { "0" }).collect();
    for simulator in [Icarus, Verilator] {
        let got = build(simulator, "tb_compare", &[], "compare").simulate(&input);
        assert_eq!(got, want, "{simulator:?}");
    }
}

struct Job {
    seed: u8,
    first: u64,
    target: [u8; 32],
    clocks: u64,
    /// The host takes a hit in one of this many clocks.
    interval: u64,
    lost: bool,
}

/// The hits of `pow_miner.v` against the CPU, over jobs loaded back to back.
fn check_miner(simulator: Simulator, cores: u64) {
    // Clocks from `load` until the first hit can be read (219), and the time for the others to
    // reach the host.
    const FIRST_RESULT: u64 = 219;
    const SETTLE: u64 = 40;

    let bench = build(
        simulator,
        "tb_miner",
        &[("CORES", cores)],
        &format!("miner{cores}"),
    );
    // Icarus runs few clocks and needs dense hits. Several pipelines need them far apart, because
    // two hits of one pipeline must not meet in its slot. Then one hash exactly on the target.
    let (share, long) = match simulator {
        Icarus => (32, 700),
        Verilator => (4096, 20_000),
    };
    let mut sparse = [0xff; 32];
    sparse[..2].copy_from_slice(&(u16::MAX / share).to_be_bytes());
    let header = sample_header(41);
    let hashes = (0..64).map(|i| pow_hash_at(&header, 1000 + i));
    let exact = hashes.min().expect("64 hashes");
    let mut below = exact;
    let last = below.iter().rposition(|b| *b != 0).expect("not zero");
    below[last] -= 1;
    below[last + 1..].fill(0xff);

    let job = |seed, first, target, clocks, interval, lost| Job {
        seed,
        first,
        target,
        clocks,
        interval,
        lost,
    };
    let jobs = [
        // Every hash is a hit, so stale hits, a wrong first counter or a wrong stride would show.
        // One pipeline can report a hit in every clock, more than one cannot.
        job(40, 7, [0xff; 32], 600, 1, cores > 1),
        job(41, 1000, exact, 400, 1, false),
        job(41, 1000, below, 400, 1, false),
        job(42, u64::from(u32::MAX) - 200, sparse, long, 1, false),
        job(43, u64::MAX - 200, sparse, long, 1, false),
        // The host is too slow, and the design has to say so. The next job clears the mark.
        job(44, 0, [0xff; 32], 600, 64, true),
        // Cut off before its first result.
        job(45, 0, [0xff; 32], 200, 1, false),
        job(46, 0, [0; 32], 400, 1, false),
        job(47, 1 << 63, sparse, long, 3, false),
    ];
    let mut input = String::new();
    for job in &jobs {
        let header = sample_header(job.seed);
        input += &format!(
            "{} {} {} {:016x} {:x} {:x}\n",
            bus(&header),
            bus(&pow_context(&header)),
            hex(&job.target),
            job.first,
            job.clocks,
            job.interval
        );
    }

    let output = bench.simulate(&input);
    let mut lines = output.iter();
    for (index, job) in jobs.iter().enumerate() {
        let name = format!("job {index}, {cores} pipelines, {simulator:?}");
        let mut got = Vec::new();
        let lost = loop {
            let line = lines.next().expect("an end for every job");
            if let Some(lost) = line.strip_prefix("end ") {
                break lost == "1";
            }
            let counter = u64::from_str_radix(line, 16).unwrap_or_else(|_| panic!("{line}"));
            got.push(counter.wrapping_sub(job.first));
        };
        assert_eq!(lost, job.lost, "hits_lost, {name}");
        got.sort_unstable();

        // Offsets below `sure` must be reported, and none at or above `possible` can be yet.
        let sure = cores * job.clocks.saturating_sub(FIRST_RESULT + SETTLE);
        let possible = cores * job.clocks.saturating_sub(FIRST_RESULT);
        let header = sample_header(job.seed);
        let want: Vec<u64> = (0..possible)
            .filter(|i| pow_hash_at(&header, job.first.wrapping_add(*i)) <= job.target)
            .collect();
        assert!(got.windows(2).all(|w| w[0] < w[1]), "a hit twice, {name}");
        assert!(got.iter().all(|i| want.contains(i)), "a wrong hit, {name}");
        if job.lost {
            assert!(got.len() >= 5, "{} hits, {name}", got.len());
        } else {
            let sure_count = want.iter().filter(|i| **i < sure).count();
            assert_eq!(
                got[..sure_count],
                want[..sure_count],
                "a missed hit, {name}"
            );
        }
        match index {
            1 => assert!(got.contains(
                &(0..64)
                    .find(|i| pow_hash_at(&header, 1000 + i) == exact)
                    .unwrap()
            )),
            2 => assert!(
                got.iter().all(|i| *i >= 64),
                "hits above the target, {name}"
            ),
            3 | 4 | 8 => assert!(got.len() > 2, "too few hits to test anything, {name}"),
            6 | 7 => assert!(got.is_empty(), "{name}"),
            _ => {}
        }
    }
    assert_eq!(lines.next(), None);
}

#[test]
#[ignore = "needs Icarus Verilog"]
fn one_pipeline_finds_the_hits_in_icarus() {
    check_miner(Icarus, 1);
}

#[test]
#[ignore = "needs Verilator"]
fn pipelines_share_the_counters_in_verilator() {
    // Side by side, because building each one takes a while.
    std::thread::scope(|scope| {
        for cores in [1, 3] {
            scope.spawn(move || check_miner(Verilator, cores));
        }
    });
}

/// The bytes of a job on the serial line, and the check value the board must answer.
fn uart_job(header: &[u8], target: &[u8; 32]) -> (Vec<u8>, u64) {
    let mut bytes = header.to_vec();
    bytes.extend(pow_context(header));
    bytes.extend(target.iter().rev());
    assert_eq!(bytes.len(), 208);
    let words = bytes
        .chunks(8)
        .map(|w| u64::from_le_bytes(w.try_into().expect("8 bytes")));
    let check = words.fold(0, |check, word| check ^ word);
    bytes.insert(0, 0x4a);
    (bytes, check)
}

/// `pow_uart.v` over its two pins, with the host's clock 1.6% fast, exact and 1.6% slow.
#[test]
#[ignore = "needs Verilator"]
fn serial_link_carries_jobs_and_hits() {
    let bench = build(Verilator, "tb_uart", &[("CORES", 2)], "uart");
    for host_bit in [63, 64, 65] {
        check_uart(&bench, host_bit);
    }
}

fn check_uart(bench: &Bench, host_bit: u64) {
    let send = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("0 {b:x}\n")).collect() };
    // One hash in 16,384.
    let mut target = [0xff; 32];
    target[..2].copy_from_slice(&[0, 0x03]);
    let (first, second, third) = (sample_header(50), sample_header(51), sample_header(52));
    let (first_job, first_check) = uart_job(&first, &target);
    let (second_job, second_check) = uart_job(&second, &target);
    let (third_job, third_check) = uart_job(&third, &[0xff; 32]);

    let mut input = format!("3 {host_bit:x}\n");
    // Noise between jobs: every byte but the one that starts a job.
    input += &send(&(0..=255).filter(|b| *b != 0x4a).collect::<Vec<u8>>());
    // A pause inside a job, shorter than IDLE_CLOCKS (64 bit times here), does no harm.
    input += &send(&first_job[..100]);
    input += "1 28\n";
    input += &send(&first_job[100..]);
    input += "1 1800\n";
    // A job with a bad stop bit, and right after it a whole one.
    input += &send(&third_job[..100]);
    input += "2 0\n1 2\n";
    input += &send(&second_job);
    input += "1 1800\n";
    // A job that stops halfway, and 96 bit times later a whole one.
    input += &send(&second_job[..100]);
    input += "1 60\n";
    // Every hash is a hit, far more than the line can carry.
    input += &send(&third_job);
    input += "1 400\n";
    // A hit of that job is still waiting for the line when this one is loaded.
    input += &send(&first_job);
    input += "1 1800\n";

    let output = bench.simulate(&input);
    let bytes: Vec<u8> = output
        .iter()
        .map(|line| u8::from_str_radix(line, 16).unwrap_or_else(|_| panic!("{line}")))
        .collect();
    let mut messages = bytes
        .chunks_exact(9)
        .map(|m| {
            (
                m[0],
                u64::from_le_bytes(m[1..].try_into().expect("8 bytes")),
            )
        })
        .peekable();

    for (header, check, target, minimum) in [
        (&first, first_check, target, 5),
        (&second, second_check, target, 5),
        (&third, third_check, [0xff; 32], 5),
        (&first, first_check, target, 5),
    ] {
        assert_eq!(messages.next(), Some((0x4a, check)), "{host_bit}");
        let start = u64::from_le_bytes(header[24..32].try_into().expect("8 bytes"));
        let mut offsets = Vec::new();
        while let Some((kind, counter)) = messages.next_if(|m| m.0 != 0x4a) {
            // The flooded job drops hits while its answer is sent, before its first hit is.
            let flooded = target == [0xff; 32];
            assert_eq!(kind, if flooded { 0x4c } else { 0x48 }, "{host_bit}");
            assert!(pow_hash_at(header, counter) <= target, "{host_bit}");
            offsets.push(counter.wrapping_sub(start));
        }
        assert!(
            offsets.len() >= minimum,
            "{} hits, {host_bit}",
            offsets.len()
        );
        if target != [0xff; 32] {
            offsets.sort_unstable();
            let last = *offsets.last().expect("hits");
            let want: Vec<u64> = (0..=last)
                .filter(|i| pow_hash_at(header, start.wrapping_add(*i)) <= target)
                .collect();
            assert_eq!(offsets, want, "{host_bit}");
        }
    }
    assert_eq!(messages.next(), None, "{host_bit}");
}

/// After a reset nothing of the time before it may be left: no answer or hit that waits for the line,
/// and no half job.
#[test]
#[ignore = "needs Verilator"]
fn serial_link_forgets_everything_at_a_reset() {
    let bench = build(Verilator, "tb_uart", &[("CORES", 2)], "uart-reset");
    let send = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("0 {b:x}\n")).collect() };
    let mut target = [0xff; 32];
    target[..2].copy_from_slice(&[0, 0x03]);
    let (flood_job, _) = uart_job(&sample_header(53), &[0xff; 32]);
    let (job, check) = uart_job(&sample_header(54), &target);
    let start = u64::from_le_bytes(sample_header(54)[24..32].try_into().expect("8 bytes"));

    let mut input = String::from("3 40\n");
    // Hits fill the line, and one more waits for it.
    input += &(send(&flood_job) + "1 400\n4 e\n1 100\n");
    // The same, with the answer to another job waiting.
    input += &(send(&flood_job) + "1 400\n" + &send(&job) + "4 e\n1 100\n");
    // Half a job, and then a whole one.
    input += &(send(&flood_job[..100]) + "4 e\n" + &send(&job) + "1 1800\n");

    let output = bench.simulate(&input);
    let parts: Vec<&[String]> = output.split(|line| line == "reset").collect();
    assert_eq!(parts.len(), 4);
    // The next message after the first reset answers the next job, and after the second there is none.
    assert_eq!(parts[1].first().map(String::as_str), Some("4a"));
    assert!(parts[2].is_empty(), "{:?}", parts[2]);
    let bytes: Vec<u8> = parts[3]
        .iter()
        .map(|line| u8::from_str_radix(line, 16).unwrap_or_else(|_| panic!("{line}")))
        .collect();
    let value = |m: &[u8]| u64::from_le_bytes(m[1..].try_into().expect("8 bytes"));
    let mut messages = bytes.chunks_exact(9);
    assert_eq!(messages.next().map(value), Some(check));
    let hits: Vec<u64> = messages.map(value).collect();
    assert!(hits.len() >= 5, "{} hits", hits.len());
    for hit in hits {
        assert!(hit.wrapping_sub(start) < 1 << 20);
        assert!(pow_hash_at(&sample_header(54), hit) <= target);
    }
}

/// A running simulation as a serial port. It stands still while the host thinks, so the result does
/// not depend on the speed of the computer.
struct Simulated {
    program: std::process::Child,
    unread: std::collections::VecDeque<u8>,
}

impl Simulated {
    fn start(bench: &Bench) -> Self {
        let mut command = Command::new(&bench.program);
        command.args(["+in=/dev/stdin", "+out=/dev/stdout"]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        Simulated {
            program: command.spawn().expect("the simulation starts"),
            unread: Default::default(),
        }
    }

    /// Runs the actions and reads what the card sent until they are done.
    fn act(&mut self, actions: &str) -> io::Result<()> {
        let pipe = self.program.stdin.as_mut().expect("piped");
        pipe.write_all(format!("{actions}5 0\n").as_bytes())?;
        pipe.flush()?;
        // One byte at a time: a buffer would keep what comes after the mark.
        let pipe = self.program.stdout.as_mut().expect("piped");
        let mut line = String::new();
        loop {
            let mut byte = [0];
            pipe.read_exact(&mut byte)?;
            if byte[0] != b'\n' {
                line.push(byte[0].into());
                continue;
            }
            if line == "mark" {
                return Ok(());
            }
            let sent = u8::from_str_radix(&line, 16).map_err(|_| io::Error::other(line.clone()))?;
            self.unread.push_back(sent);
            line.clear();
        }
    }
}

impl Drop for Simulated {
    fn drop(&mut self) {
        let _ = self.program.kill();
        let _ = self.program.wait();
    }
}

impl Port for Simulated {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.act(
            &bytes
                .iter()
                .map(|b| format!("0 {b:x}\n"))
                .collect::<String>(),
        )
    }

    /// `wait` is 1,000 bit times here, time for about 10 messages.
    fn receive(&mut self, buffer: &mut [u8], _wait: Duration) -> io::Result<usize> {
        for _ in 0..10 {
            if !self.unread.is_empty() {
                break;
            }
            self.act("1 64\n")?;
        }
        let count = self.unread.len().min(buffer.len());
        for (slot, byte) in buffer.iter_mut().zip(self.unread.drain(..count)) {
            *slot = byte;
        }
        Ok(count)
    }

    /// 115,200 bit times are a second, as on the real line.
    fn quiet(&mut self, time: Duration) -> io::Result<()> {
        self.act(&format!("1 {:x}\n", time.as_millis() * 1152 / 10))
    }
}

/// The host program runs the design, alone with two pipelines and in the wrapper for the AXKU5.
#[test]
#[ignore = "needs Verilator"]
fn the_host_program_runs_the_design() {
    std::thread::scope(|scope| {
        for (name, parameter) in [("host", ("CORES", 2)), ("host-axku5", ("BOARD", 1))] {
            scope.spawn(move || {
                let bench = build(Verilator, "tb_uart", &[parameter], name);
                let mut card = Simulated::start(&bench);
                // The card waits for the rest of a job that the host of before did not finish.
                card.send(&[0x4a; 100]).expect("sent");
                let mut link = Link::new(card);
                assert_eq!(check(&mut link, 2048).expect(name), 4);
            });
        }
    });
}

/// Yosys knows the ports and parameters of the chip's real cells.
#[test]
#[ignore = "needs Yosys"]
fn the_wrapper_fits_the_cells_of_the_chip() {
    let mut files = rtl_files();
    files.push(board_files()[0].clone());
    let files: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
    run(Command::new("yosys").args(["-q", "-p"]).arg(format!(
        "read_verilog {}; read_verilog -lib +/xilinx/cells_sim.v +/xilinx/cells_xtra.v; \
         hierarchy -check -top axku5; proc; check -assert",
        files.join(" ")
    )));
}

#[test]
#[ignore = "needs Verilator"]
fn lint_is_clean() {
    for (top, parameter) in [("pow_uart", "-GCORES=3"), ("axku5", "-GCLOCK_DIVIDE=6")] {
        let mut command = Command::new("verilator");
        command.args(["--lint-only", "-Wall", "--top-module", top, parameter]);
        run(command.args(rtl_files()).args(board_files()));
    }
}
