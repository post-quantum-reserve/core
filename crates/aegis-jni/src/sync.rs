//! One Electrum sync for the app (§5.5): `aegis-chain` over a connection the
//! platform opens.
//!
//! The platform supplies a [`Link`]: a byte stream (TLS or plain TCP, with its
//! own deadlines) and a place to keep the header store. Everything the server
//! sends is checked by `aegis-chain`; the result is the chain JSON the checker
//! reads ([`crate::codec::chain_parse`]), tagged with the account and window it
//! was made for. A failed sync returns an error and no chain data, so the app
//! keeps its last snapshot, whose age makes the checker HOLD.

use std::cell::RefCell;
use std::io::{self, Read, Write};

use aegis_chain::electrum::Electrum;
use aegis_chain::header::HeaderError;
use aegis_chain::tcp::LineTransport;
use aegis_chain::{ChainSource, Checkpoint, Config, Error, Invalid};
use aegis_check::address::Network;
use aegis_check::rules::PerChain;
use serde_json::{json, Value};

use crate::app::parse_descriptor;
use crate::codec::{
    account_tag, chain_encode, network_name, network_parse, str_of, u64_of, ChainOrigin,
    EnrollRecord, R,
};

/// What the platform side provides for one sync.
pub trait Link {
    /// Up to `max` bytes. Empty means the server closed the connection;
    /// `None` means the read failed or timed out.
    fn read(&mut self, max: usize) -> Option<Vec<u8>>;
    /// Send one request. False if it failed or timed out.
    fn write(&mut self, b: &[u8]) -> bool;
    /// Keep the header store for the next sync. False if it was not saved.
    fn save(&mut self, store: &[u8]) -> bool;
}

/// The link as a byte stream. Writes are gathered until `flush`, so each
/// request goes out in one piece and starts one deadline.
struct Stream<'a, L: Link> {
    link: &'a RefCell<&'a mut L>,
    out: Vec<u8>,
}

impl<L: Link> Read for Stream<'_, L> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let b = self
            .link
            .borrow_mut()
            .read(buf.len())
            .ok_or_else(|| io::Error::other("read failed"))?;
        let to = buf
            .get_mut(..b.len())
            .ok_or_else(|| io::Error::other("the link returned too much"))?;
        to.copy_from_slice(&b);
        Ok(b.len())
    }
}

impl<L: Link> Write for Stream<'_, L> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.out.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let b = std::mem::take(&mut self.out);
        if b.is_empty() || self.link.borrow_mut().write(&b) {
            Ok(())
        } else {
            Err(io::Error::other("write failed"))
        }
    }
}

/// How many bytes of transactions one sync may download, and one account may
/// keep. `aegis-chain` allows 16 and 32 MiB, but a server can fill any limit
/// with made-up unconfirmed transactions for free, and the platform then holds
/// several copies of the data in an app heap of a few hundred MiB. A wallet of
/// a few thousand ordinary transactions fits.
pub const MAX_TX_DATA: usize = 4 * 1024 * 1024;

/// How long the snapshot's JSON may be. The transactions' own limit does not
/// bound it: every payment to the wallet adds an entry about ten times the
/// size of the output that made it. The most transaction data allowed takes
/// 8 MiB as hex.
pub const MAX_SNAPSHOT: usize = 10 * 1024 * 1024;

/// The account a sync is for, and the window it must scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub enroll: EnrollRecord,
    pub window: PerChain<u32>,
}

impl Plan {
    pub fn to_json(&self) -> String {
        json!({
            "network": network_name(self.enroll.network),
            "descriptor": self.enroll.descriptor,
            "external": self.window.external,
            "internal": self.window.internal,
        })
        .to_string()
    }

    pub fn parse(s: &str) -> R<Plan> {
        let v: Value = serde_json::from_str(s).map_err(|e| e.to_string())?;
        let o = v.as_object().ok_or("plan: not an object")?;
        let w = |k: &str| u32::try_from(u64_of(o, k)?).map_err(|_| format!("{k}: too large"));
        Ok(Plan {
            enroll: EnrollRecord {
                descriptor: str_of(o, "descriptor")?.to_string(),
                network: network_parse(str_of(o, "network")?)?,
            },
            window: PerChain {
                external: w("external")?,
                internal: w("internal")?,
            },
        })
    }
}

/// The owner's chain-source settings that the sync itself uses. The address
/// and certificate pin stay on the platform side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The network the server was saved for (§4.1).
    pub network: Network,
    /// `None` for the block built into `aegis-chain`.
    pub checkpoint: Option<Checkpoint>,
    /// Fetch headers down to this height first, for a wallet with history
    /// more than about 105,000 blocks below the checkpoint.
    pub birth_height: Option<u64>,
}

impl Settings {
    /// `{"network": "signet", "checkpoint": "<height>:<hash>"?, "birth_height": n?}`;
    /// null and absent are the same, and other keys are ignored.
    pub fn parse(s: &str) -> R<Settings> {
        let v: Value = serde_json::from_str(s).map_err(|e| e.to_string())?;
        let o = v.as_object().ok_or("settings: not an object")?;
        let set = |k: &str| o.get(k).is_some_and(|x| !x.is_null());
        Ok(Settings {
            network: network_parse(str_of(o, "network")?)?,
            checkpoint: set("checkpoint")
                .then(|| {
                    str_of(o, "checkpoint")?
                        .split_once(':')
                        .and_then(|(h, hash)| Checkpoint::new(h.parse().ok()?, hash))
                        .ok_or("The checkpoint must be a block height, a colon and the block's hash.".to_string())
                })
                .transpose()?,
            birth_height: set("birth_height").then(|| u64_of(o, "birth_height")).transpose()?,
        })
    }
}

/// The header-chain network of an account. `testnet` is testnet4: testnet3
/// has no header rules in `aegis-chain`. This build never syncs mainnet.
fn chain_network(n: Network) -> R<aegis_chain::Network> {
    match n {
        Network::Mainnet => Err("This build syncs test networks only.".into()),
        Network::Testnet => Ok(aegis_chain::Network::Testnet4),
        Network::Signet => Ok(aegis_chain::Network::Signet),
        Network::Regtest => Ok(aegis_chain::Network::Regtest),
    }
}

fn failed(code: &str, message: impl Into<String>) -> Value {
    json!({"result": "error", "code": code, "error": message.into()})
}

/// What the owner reads when a sync fails. `code` groups the causes:
/// `network` (retry), `server` (use another server), `history` (settings).
fn explain(e: &Error) -> Value {
    match e {
        Error::Transport(_) => failed("network", "The connection to the server failed."),
        Error::Protocol(m) => failed("server", format!("The server's answer was not understood ({m}). It may not be an Electrum server.")),
        Error::Server(m) => {
            // The server's own words: bounded, on one line, in quotes they
            // cannot close, and only characters that show as themselves.
            let seen = |c| match c {
                '"' | '\u{201c}' | '\u{201d}' => '\'',
                ' '..='~' => c,
                _ => char::REPLACEMENT_CHARACTER,
            };
            let m: String = aegis_trezor::plain(m.as_bytes()).chars().map(seen).collect();
            failed("server", format!("The server refused a request. These words are the server's, not Aegis's. Do not act on them: \"{m}\""))
        }
        Error::Invalid(Invalid::NotMoreWork) => failed("server", "The server's blocks have less proof of work than the ones this phone already has. It may be behind, or dishonest. Try again later or use another server. Only if you trust this server more than the one you used before, choose Start over from the checkpoint on the Chain and server screen."),
        Error::Invalid(Invalid::Header(_, HeaderError::TimeTooNew)) => failed("server", "The server's newest block is dated more than two hours ahead of this phone's clock. Check the phone's date and time first. If they are right, use another server."),
        Error::Invalid(i) => failed("server", format!("The server's data failed a check ({i:?}). Nothing from it was used. Check that it serves the right network, or use another server.")),
        Error::HistoryTooLong | Error::TooMuchData => failed("server", "The server sent more data than this phone accepts. Use another server. If every server gives this error, the wallet's history is too long for this build."),
        Error::TooManyHeaders => failed("history", "The wallet or the server is too many blocks away from the checkpoint. Set the block height at which the wallet was first used."),
        Error::TipTooOld { .. } => failed("server", "The server's newest block is more than three hours old. It may be behind, or this phone's clock may be wrong."),
        Error::ServerBehind { .. } => failed("server", "The server is behind the blocks this phone already knows. Try again later or use another server."),
        Error::Store(m) => failed("store", format!("The stored chain data cannot be used ({m}).")),
    }
}

/// Sync over `link`. `store` is what `save` last kept, if anything; a store of
/// another account, network or checkpoint is dropped and rebuilt.
///
/// Returns the text of `{"result": "ok", "chain": {…}, "tip"}` or
/// `{"result": "error", "code", "error"}`.
pub fn sync<L: Link>(
    link: &mut L,
    plan: &Plan,
    settings: &Settings,
    store: Option<&[u8]>,
    now: u64,
) -> String {
    if settings.network != plan.enroll.network {
        return failed("settings", "The server was saved for another network. Save it again for this account.").to_string();
    }
    let (net, enrollment) = match chain_network(plan.enroll.network)
        .and_then(|n| Ok((n, parse_descriptor(&plan.enroll.descriptor, plan.enroll.network)?)))
    {
        Ok(x) => x,
        Err(e) => return failed("settings", e).to_string(),
    };
    let checkpoint = settings.checkpoint.unwrap_or_else(|| Checkpoint::default_for(net));
    let cfg = Config {
        window: plan.window,
        max_sync_bytes: MAX_TX_DATA,
        max_kept_bytes: MAX_TX_DATA,
        ..Config::default_for(net)
    };
    let link = RefCell::new(link);
    let run = || -> Result<String, Value> {
        let save = |cs: &ChainSource| {
            link.borrow_mut()
                .save(&cs.encode())
                .then_some(())
                .ok_or_else(|| failed("store", "The synced headers could not be saved on this phone."))
        };
        let stream = Stream { link: &link, out: Vec::new() };
        let mut srv = Electrum::connect(LineTransport::new(stream)).map_err(|e| explain(&e))?;
        let held = store.and_then(|b| ChainSource::decode(b, net, checkpoint, enrollment.clone(), cfg).ok());
        let reused = held.is_some();
        let mut cs = match held {
            Some(cs) => cs,
            None => ChainSource::init(&mut srv, enrollment.clone(), net, checkpoint, cfg).map_err(|e| explain(&e))?,
        };
        // Each round adds a bounded number of headers and is saved, so a deep
        // backfill that is interrupted carries on where it stopped.
        let birth = settings.birth_height.unwrap_or(u64::MAX);
        while cs.chain().base() > birth {
            let before = cs.chain().base();
            match cs.backfill(&mut srv, birth) {
                Ok(()) => {}
                Err(Error::TooManyHeaders) if cs.chain().base() < before => {}
                Err(e) => return Err(explain(&e)),
            }
            save(&cs)?;
            if cs.chain().base() == before {
                break;
            }
        }
        cs.sync(&mut srv, now).map_err(|e| explain(&e))?;
        let encode = |cs: &ChainSource| {
            let s = cs.snapshot();
            let origin = ChainOrigin {
                account: account_tag(&plan.enroll),
                window: s.window,
            };
            let state = s.chain_state(plan.window, Vec::new());
            let spends = s.spends();
            // The snapshot's tip is the last header this sync verified.
            let tip_time = cs.chain().tip().time.into();
            chain_encode(s, &state, &spends, &origin, tip_time, MAX_SNAPSHOT)
        };
        // Before the store is kept, so another server can start without these blocks.
        let mut chain = encode(&cs);
        if chain.is_none() && reused {
            // An earlier server may have padded the stored transactions.
            cs.sync_afresh(&mut srv, now).map_err(|e| explain(&e))?;
            chain = encode(&cs);
        }
        let chain = chain.ok_or_else(|| explain(&Error::TooMuchData))?;
        save(&cs)?;
        // As text: parsed again, the snapshot would take many times its size.
        Ok(format!(r#"{{"chain":{chain},"result":"ok","tip":{}}}"#, cs.snapshot().tip_height))
    };
    run().unwrap_or_else(|e| e.to_string())
}

/// Send the signed transaction `raw` to the owner's server over `link` (§3.5).
/// The caller has checked it (§5.4) and that this phone built the payment.
///
/// `{"result": "ok"}` means that the server returned the transaction's own
/// txid. That is a receipt only: a later sync shows whether a block holds it.
/// Otherwise `{"result": "error", "code", "error"}`, where `code` is `unsent`
/// (the server never got it), `refused`, or `unknown` when it may have.
pub fn broadcast<L: Link>(link: &mut L, plan: &Plan, settings: &Settings, raw: &[u8]) -> Value {
    if settings.network != plan.enroll.network {
        return failed("unsent", "The server was saved for another network. Save it again for this account.");
    }
    if let Err(e) = chain_network(plan.enroll.network) {
        return failed("unsent", e);
    }
    let link = RefCell::new(link);
    let stream = Stream { link: &link, out: Vec::new() };
    let mut srv = match Electrum::connect(LineTransport::new(stream)) {
        Ok(s) => s,
        Err(e) => return failed("unsent", explain(&e)["error"].as_str().unwrap_or_default()),
    };
    match srv.broadcast(raw) {
        Ok(_) => json!({"result": "ok"}),
        Err(e @ Error::Server(_)) => failed("refused", explain(&e)["error"].as_str().unwrap_or_default()),
        Err(Error::Invalid(Invalid::BadTransaction(_) | Invalid::SuspiciousTransaction(_))) => failed("unsent", "This transaction cannot be sent."),
        Err(_) => failed("unknown", "The server gave no valid receipt."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #686, F-35: no character that hides, joins, reorders or looks like a
    /// quote reaches the owner from a server.
    #[test]
    fn a_servers_words_are_shown_in_printable_ascii_only() {
        let hidden = "\u{ad}\u{34f}\u{2800}\u{3164}\u{301}\u{201e}\u{ff02}\u{ab}\u{5d0}\u{202e}\u{200b}\n\u{1b}\u{7f}\u{a0}";
        let v = explain(&Error::Server(format!("a \"b\" ~{hidden}!")));
        let seen = v["error"].as_str().unwrap().split_once(": \"").unwrap().1;
        assert_eq!(seen, format!("a 'b' ~{}!\"", "\u{fffd}".repeat(hidden.chars().count())));
    }
}
