//! What programs on this computer ask of the node, and its way to the other nodes.

use core_types::codec::Transaction;
use node::chain::{Added, ChainStore};
use node::error::StoreError;
use node::fs::DirFs;
use node::header_rules::RealHeaders;
use node::mempool::Refused;
use node::p2p::service::Service;
use node::redb_index::RedbIndex;
use node::rules::Rules;
use node::spending::Spending;
use node_rpc::jsonrpc::{self, result, Params, RpcError};
use node_rpc::service::{Node, Peers};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError, RwLock};

pub type Store = ChainStore<DirFs, RedbIndex, Rules<Spending>>;

/// The side of the node that talks to others, until the program stops. The threads that answer
/// programs on this computer go on until the very end, so they must not own it.
pub struct Link(RwLock<Option<Service<RealHeaders>>>);

impl Link {
    pub fn new(service: Service<RealHeaders>) -> Self {
        Link(RwLock::new(Some(service)))
    }

    /// `None` once the node stops.
    pub fn with<T>(&self, work: impl FnOnce(&Service<RealHeaders>) -> T) -> Option<T> {
        let service = self.0.read().unwrap_or_else(PoisonError::into_inner);
        service.as_ref().map(work)
    }

    /// Ends all connections, once the calls that use them are done.
    pub fn stop(&self) {
        let service = self
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(service);
    }
}

fn stopping() -> StoreError {
    StoreError::Io(io::Error::other("the node is stopping"))
}

/// [`Link`] as the interface for local programs uses it.
pub struct Shared(pub Arc<Link>);

impl Peers for Shared {
    fn add_block(&self, block: &[u8], prefer: bool) -> Result<Added, StoreError> {
        let outcome = self.0.with(|service| match prefer {
            true => service.prefer_block(block),
            false => service.add_block(block),
        });
        // Without a whole header it is no block.
        let outcome = outcome.ok_or_else(stopping)??;
        Ok(outcome.map_or(Added::Invalid, |outcome| outcome.added))
    }

    fn add_payment(&self, tx: &Transaction) -> Result<Result<(), Refused>, StoreError> {
        let added = self.0.with(|service| service.add_payment(tx));
        let relays_none = || StoreError::Io(io::Error::other("this node relays no transactions"));
        added.ok_or_else(stopping)??.ok_or_else(relays_none)
    }
}

/// The methods of [`Node`], and `getnetworkinfo`.
pub struct Methods {
    pub node: Node<DirFs, RedbIndex, Rules<Spending>>,
    pub link: Arc<Link>,
    /// Where other nodes can connect.
    pub listening: Option<SocketAddr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoParams {}

#[derive(Serialize)]
struct NetworkInfo {
    listening: Option<SocketAddr>,
    connections: usize,
    /// Whether it has looked for the best chain since the start and caught up with it.
    first_sync_done: bool,
    /// Whether it has caught up with what others have shown it, but for the last 16 blocks at most.
    synced: bool,
    /// The height of the best chain by its headers. The blocks may still be missing.
    best_header_height: u64,
    last_failure: Option<String>,
}

fn info(service: &Service<RealHeaders>, listening: Option<SocketAddr>) -> NetworkInfo {
    let (first_sync_done, best_header_height) =
        service.with_headers(|h| (!h.is_first_sync(), h.tree().best_height()));
    NetworkInfo {
        listening,
        connections: service.network().connections(),
        first_sync_done,
        synced: service.is_synced(),
        best_header_height,
        last_failure: service.last_failure(),
    }
}

impl jsonrpc::Service for Methods {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        if method != "getnetworkinfo" {
            return self.node.call(method, params);
        }
        let NoParams {} = params.read()?;
        let info = self.link.with(|service| info(service, self.listening));
        result(&info.ok_or_else(stopping)?)
    }
}
