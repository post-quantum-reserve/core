//! What a fuzzer runs on the decoders of [`core_types::codec`], [`core_types::block`] and
//! [`node::p2p::message`].
//!
//! [`run`] turns the bytes of a fuzzer into one object and checks it. A broken rule is a panic,
//! which a fuzzer reports as a crash. Nothing here depends on the fuzzer, so the same checks also
//! run in ordinary tests. The README says how the parts fit together.

pub mod check;
pub mod input;
pub mod mutate;
pub mod seeds;

pub use check::{canonical, check, sha3};
pub use input::{Input, Object, Target};

/// Checks what `data` stands for. Panics if a decoder breaks a rule.
pub fn run(target: Target, data: &[u8]) {
    if let Some(input) = Input::parse(target, data) {
        check(input.object, &input.bytes);
    }
}
