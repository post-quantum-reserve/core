//! `seeds <dir>` writes the first inputs of each target to `<dir>/<target>/`, and a dictionary for
//! AFL++ to `<dir>/dictionary`.
//!
//! `check <target> <file>...` checks inputs, for example a crash that the fuzzer found.
//!
//! `cases <count> <seed> <dir>...` prints lines `<object> <hex> <answer>` for the programs in
//! `reference/`: each input in `<dir>/<target>/`, then `count` changed ones for each object. The
//! answer is what [`canonical`] returns, in hexadecimal, or `refused`.

use decoder_fuzz::input::by_object;
use decoder_fuzz::mutate::{mutated, Random};
use decoder_fuzz::{canonical, run, seeds, Input, Target};
use std::error::Error;
use std::fs;
use std::io::{stdout, BufWriter, Write};
use std::path::Path;

/// Longer objects are left out of `cases`. This still holds six signatures and a
/// block of 4,097 of the smallest transactions, one too many.
const MAX_CASE_BYTES: usize = 50_000;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["seeds", dir] => write_seeds(Path::new(dir)),
        ["check", target, files @ ..] if !files.is_empty() => {
            let target = Target::from_name(target).ok_or("unknown target")?;
            for file in files {
                println!("{file}");
                run(target, &fs::read(file)?);
            }
            Ok(())
        }
        ["cases", count, seed, dirs @ ..] if !dirs.is_empty() => {
            write_cases(count.parse()?, Random(seed.parse()?), dirs)
        }
        _ => Err(
            "usage: seeds <dir> | check <target> <file>... | cases <count> <seed> <dir>...".into(),
        ),
    }
}

fn write_seeds(dir: &Path) -> Result<(), Box<dyn Error>> {
    for (name, target) in Target::ALL {
        let dir = dir.join(name);
        fs::create_dir_all(&dir)?;
        for (i, data) in seeds::inputs(target).iter().enumerate() {
            fs::write(dir.join(format!("seed-{i:03}")), data)?;
        }
    }
    let mut dictionary = String::new();
    for token in seeds::dictionary() {
        let bytes: String = token.iter().map(|b| format!("\\x{b:02x}")).collect();
        dictionary += &format!("\"{bytes}\"\n");
    }
    fs::write(dir.join("dictionary"), dictionary)?;
    Ok(())
}

fn write_cases(count: usize, mut random: Random, dirs: &[&str]) -> Result<(), Box<dyn Error>> {
    let mut out = BufWriter::new(stdout().lock());
    for (name, target) in Target::ALL {
        let mut inputs = Vec::new();
        for dir in dirs {
            for entry in fs::read_dir(Path::new(dir).join(name))? {
                let path = entry?.path();
                if path.is_file() {
                    inputs.push(fs::read(path)?);
                }
            }
        }
        // The order of a directory is not fixed.
        inputs.sort();
        inputs.dedup();
        if inputs.is_empty() {
            return Err(format!("no inputs for {name}").into());
        }
        let mut changed = Vec::new();
        for group in by_object(target, inputs.clone()) {
            changed.extend((0..count).map(|_| mutated(&mut random, &group)));
        }
        for data in inputs.iter().chain(&changed) {
            if let Some(input) = Input::parse(target, data) {
                if input.bytes.len() <= MAX_CASE_BYTES {
                    let answer = canonical(input.object, &input.bytes);
                    let answer = answer.map_or("refused".into(), |bytes| hex(&bytes));
                    writeln!(
                        out,
                        "{} {} {answer}",
                        input.object.name(),
                        hex(&input.bytes)
                    )?;
                }
            }
        }
    }
    out.flush()?;
    Ok(())
}

/// `-` for no bytes, so that a line always has three words.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    if bytes.is_empty() {
        return "-".into();
    }
    let digits = bytes.iter().flat_map(|b| [b >> 4, b & 15]);
    digits.map(|d| DIGITS[usize::from(d)] as char).collect()
}
