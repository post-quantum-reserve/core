//! `decoder-fuzz-afl <target>`: runs under AFL++. Start it with `fuzz.sh`.

use decoder_fuzz::{run, Target};

fn main() {
    let name = std::env::args().nth(1).unwrap_or_default();
    let target = Target::from_name(&name).expect("the name of a target");
    afl::fuzz!(|data: &[u8]| run(target, data));
}
