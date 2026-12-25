//! Testnet v0 node interface prototype (#86 slice N3, #96): block templates for miners, and a
//! JSON-RPC server for programs on the same computer. `docs/node-rpc.md` describes both.
//!
//! Status: Rust-only prototype. It decides nothing about validity. Every transaction, template and
//! submitted block goes through the rules of the [`node::chain::ChainStore`] it is given, and no
//! real implementation of those may be wired in before they pass `ARCHITECTURE.md` §8.
#![forbid(unsafe_code)]

pub mod chain_spec;
pub mod client;
pub mod hex;
pub mod http;
pub mod jsonrpc;
pub mod limits;
pub mod mining;
pub mod server;
pub mod service;
pub mod template;
