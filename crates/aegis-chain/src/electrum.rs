//! Electrum protocol client (JSON-RPC 2.0, one JSON object per line), covering
//! the read-only queries `Source` needs plus `blockchain.transaction.broadcast`
//! via [`Electrum::broadcast`]. Uses the `blockchain.scripthash.*` methods,
//! which every common server (ElectrumX, Fulcrum, electrs) serves at protocol
//! 1.4, and accepts both the 1.4 and 1.6 reply shapes.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::header::Header;
use crate::source::{Error, HistoryItem, Invalid, MerkleProof, Source};
use crate::{from_hex, hash_from_display_hex, hash_to_display_hex, to_hex, Hash};

/// Moves request and reply lines. TLS, Tor or a platform socket can sit
/// behind it; the checks in this crate do not depend on the transport.
pub trait Transport {
    /// Send one line (without the newline).
    fn send(&mut self, line: &str) -> Result<(), Error>;
    /// Receive one line (without the newline) of at most `max` bytes. A
    /// longer one is `Error::TooMuchData`, found without holding more than
    /// about `max` bytes of it: the limit comes with the request, so an
    /// implementation cannot read first and measure afterwards.
    fn recv(&mut self, max: usize) -> Result<String, Error>;
}

/// Notifications skipped while waiting for one reply, and the longest
/// notification line skipped (real ones are under 1 KiB).
const MAX_SKIPPED: usize = 100;
const MAX_NOTIFICATION: usize = 4096;
/// Longest reply to the small fixed-shape calls (version, tip, proof).
pub const SMALL_REPLY: usize = 8192;
/// Longest history reply by default: about 2,500 entries.
pub const HISTORY_REPLY: usize = 256 * 1024;
/// Fewest JSON values any reply may hold (some 340 KB at 633 bytes each), more than any reply without a list needs.
const MIN_VALUES: usize = 512;

/// The most JSON values accepted in a line of up to `max` bytes. A parsed
/// value takes far more memory than its text: `{"":0},` is 7 bytes and over
/// 600 once parsed. The densest honest reply, a history, has 4 values in
/// about 90 bytes.
fn max_values(max: usize) -> usize {
    (max / 16).max(MIN_VALUES)
}

/// An upper bound on the JSON values in `line`, counted without parsing it:
/// every value but the first follows a `[`, `{` or `,` outside a string (an
/// object's member is counted at the mark before its key).
fn count_values(line: &str) -> usize {
    let (mut n, mut text, mut escaped) = (1, false, false);
    for b in line.bytes() {
        if text {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => text = false,
                _ => {}
            }
        } else {
            match b {
                b'"' => text = true,
                b'[' | b'{' | b',' => n += 1,
                _ => {}
            }
        }
    }
    n
}

/// The only place a line from the server becomes JSON values: it is refused
/// first if it is longer than `max` bytes or holds more than `values` values.
fn parse_line(line: &str, max: usize, values: usize) -> Result<Value, Error> {
    if line.len() > max || count_values(line) > values {
        return Err(Error::TooMuchData);
    }
    serde_json::from_str(line).map_err(|_| proto("JSON"))
}

pub struct Electrum<T: Transport> {
    t: T,
    next_id: u64,
    /// The protocol version the server chose.
    pub protocol: String,
    /// The server's software string.
    pub server: String,
    /// Longest `get_history` reply accepted, in bytes.
    pub history_reply_limit: usize,
}

fn proto(m: &str) -> Error {
    Error::Protocol(m.to_string())
}

impl<T: Transport> Electrum<T> {
    /// Open a session: `server.version` must be the first message.
    pub fn connect(t: T) -> Result<Self, Error> {
        let mut e = Electrum {
            t,
            next_id: 0,
            protocol: String::new(),
            server: String::new(),
            history_reply_limit: HISTORY_REPLY,
        };
        let r = e.call_limited(
            "server.version",
            json!(["aegis-chain", ["1.4", "1.6"]]),
            SMALL_REPLY,
        )?;
        let a = r
            .as_array()
            .filter(|a| a.len() == 2)
            .ok_or_else(|| proto("server.version"))?;
        e.server = a[0]
            .as_str()
            .ok_or_else(|| proto("server.version"))?
            .to_string();
        e.protocol = a[1]
            .as_str()
            .filter(|v| offered(v))
            .ok_or_else(|| proto("server.version"))?
            .to_string();
        Ok(e)
    }

    pub fn into_inner(self) -> T {
        self.t
    }

    /// One request and its reply, read only if its line is at most `max`
    /// bytes with at most one JSON value for every 16 of them (or 512), so
    /// every reply is bounded before it is parsed.
    pub fn call_limited(
        &mut self,
        method: &str,
        params: Value,
        max: usize,
    ) -> Result<Value, Error> {
        self.request(method, params, max, max_values(max))
    }

    fn request(
        &mut self,
        method: &str,
        params: Value,
        max: usize,
        values: usize,
    ) -> Result<Value, Error> {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.t.send(&req.to_string())?;
        for _ in 0..MAX_SKIPPED {
            // A notification may come first, whatever the reply's own limit.
            let longest = max.max(MAX_NOTIFICATION);
            let line = self.t.recv(longest)?;
            let Value::Object(mut obj) = parse_line(&line, longest, values)? else {
                return Err(proto("reply is not an object"));
            };
            match obj.get("id") {
                None | Some(Value::Null) if obj.contains_key("method") => {
                    if line.len() > MAX_NOTIFICATION {
                        return Err(Error::TooMuchData);
                    }
                    continue;
                }
                Some(x) if x.as_u64() == Some(id) => {
                    if line.len() > max {
                        return Err(Error::TooMuchData);
                    }
                }
                _ => return Err(proto("reply id")),
            }
            if let Some(err) = obj.get("error").filter(|e| !e.is_null()) {
                let msg = err
                    .get("message")
                    .and_then(Value::as_str)
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| err.to_string());
                return Err(Error::Server(msg));
            }
            return obj.remove("result").ok_or_else(|| proto("no result"));
        }
        Err(proto("too many notifications"))
    }

    /// Submit a verified raw transaction (`blockchain.transaction.broadcast`)
    /// and check that the server echoes back its exact txid (confirming the
    /// server's submission receipt, not network propagation or block inclusion).
    ///
    /// Refuses payloads above [`crate::wallet::MAX_TX_BYTES`], bytes that do
    /// not parse as a canonical transaction with at least one input and output,
    /// and transactions whose witness-stripped serialization is 64 bytes
    /// (`Invalid::SuspiciousTransaction`, CVE-2017-12842) before sending anything
    /// on the transport.
    pub fn broadcast(&mut self, raw_tx: &[u8]) -> Result<Hash, Error> {
        if raw_tx.len() > crate::wallet::MAX_TX_BYTES {
            return Err(Error::TooMuchData);
        }
        let tx = aegis_check::tx::parse_tx(raw_tx, true)
            .map_err(|_| Error::from(Invalid::BadTransaction([0; 32])))?;
        let expected_txid = tx.txid();
        if tx.inputs.is_empty() || tx.outputs.is_empty() {
            return Err(Invalid::BadTransaction(expected_txid).into());
        }
        if tx.serialize_no_witness().len() == 64 {
            return Err(Invalid::SuspiciousTransaction(expected_txid).into());
        }
        let r = self.call_limited(
            "blockchain.transaction.broadcast",
            json!([to_hex(raw_tx)]),
            SMALL_REPLY,
        )?;
        let returned = display_hash(&r)?;
        if returned != expected_txid {
            return Err(Invalid::TxidMismatch(expected_txid).into());
        }
        Ok(expected_txid)
    }
}

/// A version inside the offered range 1.4 ..= 1.6 (such as 1.4.2 or 1.5).
fn offered(v: &str) -> bool {
    let mut parts = [0u32; 3];
    let mut n = 0;
    for p in v.split('.') {
        if n == 3 || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.len() > 4 {
            return false;
        }
        parts[n] = p.parse().unwrap_or(u32::MAX);
        n += 1;
    }
    n >= 2 && ([1, 4, 0]..=[1, 6, 0]).contains(&parts)
}

/// Electrum's script hash: SHA-256 of the output script, hex in reversed order.
pub fn script_hash(script: &[u8]) -> String {
    let h: [u8; 32] = Sha256::digest(script).into();
    hash_to_display_hex(&h)
}

fn header_hex(s: &str) -> Result<Header, Error> {
    from_hex(s)
        .and_then(|b| Header::parse(&b))
        .ok_or_else(|| proto("header"))
}

fn display_hash(v: &Value) -> Result<Hash, Error> {
    v.as_str()
        .and_then(hash_from_display_hex)
        .ok_or_else(|| proto("hash"))
}

impl<T: Transport> Source for Electrum<T> {
    fn tip(&mut self) -> Result<(u64, Header), Error> {
        let r = self.call_limited("blockchain.headers.subscribe", json!([]), SMALL_REPLY)?;
        let height = r
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| proto("height"))?;
        let hex = r
            .get("hex")
            .and_then(Value::as_str)
            .ok_or_else(|| proto("hex"))?;
        Ok((height, header_hex(hex)?))
    }

    fn headers(&mut self, start: u64, count: u32) -> Result<Vec<Header>, Error> {
        let r = self.request(
            "blockchain.block.headers",
            json!([start, count]),
            count as usize * 170 + 1024,
            count as usize + MIN_VALUES,
        )?;
        let n = r
            .get("count")
            .and_then(Value::as_u64)
            .ok_or_else(|| proto("count"))?;
        let out: Vec<Header> = if let Some(list) = r.get("headers").and_then(Value::as_array) {
            list.iter()
                .map(|h| {
                    h.as_str()
                        .ok_or_else(|| proto("header"))
                        .and_then(header_hex)
                })
                .collect::<Result<_, _>>()?
        } else {
            let hex = r
                .get("hex")
                .and_then(Value::as_str)
                .ok_or_else(|| proto("hex"))?;
            let b = from_hex(hex).ok_or_else(|| proto("hex"))?;
            if b.len() % 80 != 0 {
                return Err(proto("header length"));
            }
            b.chunks(80)
                .map(|c| Header::parse(c).ok_or_else(|| proto("header")))
                .collect::<Result<_, _>>()?
        };
        if out.len() as u64 != n || n > count as u64 {
            return Err(proto("count"));
        }
        Ok(out)
    }

    fn history(&mut self, script: &[u8]) -> Result<Vec<HistoryItem>, Error> {
        let limit = self.history_reply_limit;
        let r = self.call_limited(
            "blockchain.scripthash.get_history",
            json!([script_hash(script)]),
            limit,
        )?;
        let list = match &r {
            Value::Array(a) => a,
            Value::Object(o) => o
                .get("history")
                .and_then(Value::as_array)
                .ok_or_else(|| proto("history"))?,
            _ => return Err(proto("history")),
        };
        list.iter()
            .map(|e| {
                Ok(HistoryItem {
                    txid: display_hash(e.get("tx_hash").unwrap_or(&Value::Null))?,
                    height: e
                        .get("height")
                        .and_then(Value::as_i64)
                        .ok_or_else(|| proto("height"))?,
                })
            })
            .collect()
    }

    fn transaction(&mut self, txid: &Hash) -> Result<Vec<u8>, Error> {
        // Long, but a single string.
        let r = self.request(
            "blockchain.transaction.get",
            json!([hash_to_display_hex(txid)]),
            2 * crate::wallet::MAX_TX_BYTES + 256,
            MIN_VALUES,
        )?;
        r.as_str()
            .and_then(from_hex)
            .ok_or_else(|| proto("transaction hex"))
    }

    fn merkle(&mut self, txid: &Hash, height: u64) -> Result<MerkleProof, Error> {
        let r = self.call_limited(
            "blockchain.transaction.get_merkle",
            json!([hash_to_display_hex(txid), height]),
            SMALL_REPLY,
        )?;
        if r.get("block_height").and_then(Value::as_u64) != Some(height) {
            return Err(proto("block_height"));
        }
        let pos = r
            .get("pos")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok())
            .ok_or_else(|| proto("pos"))?;
        let branch = r
            .get("merkle")
            .and_then(Value::as_array)
            .ok_or_else(|| proto("merkle"))?
            .iter()
            .map(display_hash)
            .collect::<Result<Vec<_>, _>>()?;
        if branch.len() > 32 {
            return Err(proto(&format!("merkle branch of {}", branch.len())));
        }
        Ok(MerkleProof { pos, branch })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_never_undercounted() {
        // Counted by hand: (line, marks outside text plus one, values).
        for (line, marks, values) in [
            ("0", 1, 1),
            ("[]", 2, 1),
            ("[[],{}]", 5, 3),
            (r#"{"a":1,"b":[2,3]}"#, 5, 5),
            // Marks inside text do not count, also after an escaped quote.
            (r#"{"a":"[,{","b":"\",[,"}"#, 3, 3),
            (r#"["\"[,{",0]"#, 3, 3),
            // An escaped backslash ends no text, but the quote after it does.
            (r#"["\\",0,0]"#, 4, 4),
        ] {
            assert_eq!(count_values(line), marks, "{line}");
            assert!(count_values(line) >= values, "{line}");
        }
    }

    #[test]
    fn a_long_line_is_refused_before_it_is_parsed() {
        // Not JSON, so only a line that reaches the parser says so.
        assert_eq!(parse_line("xxxx", 4, 9), Err(proto("JSON")));
        assert_eq!(parse_line("xxxxx", 4, 9), Err(Error::TooMuchData));
        assert_eq!(parse_line("[[]]", 4, 3), Ok(json!([[]])));
        assert_eq!(parse_line("[[]]", 4, 2), Err(Error::TooMuchData));
    }

    #[test]
    fn the_least_and_the_proportional_value_limit() {
        assert_eq!(max_values(0), 512);
        assert_eq!(max_values(512 * 16), 512);
        assert_eq!(max_values(513 * 16), 513);
    }
}
