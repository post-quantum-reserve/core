//! A fake Electrum server answering JSON-RPC lines from the server states
//! that tests/data/gen_regtest.py wrote. No network.
#![allow(dead_code)]

use std::collections::VecDeque;

use aegis_chain::electrum::Transport;
use aegis_chain::Error;
use serde_json::{json, Value};

pub fn data(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// Rewrites a reply: (method, params, result).
pub type Hook = Box<dyn FnMut(&str, &Value, &mut Value)>;

pub struct FakeServer {
    pub state: Value,
    /// Reply in the protocol 1.6 shape (`headers` array, history object).
    pub v16: bool,
    /// Send a `blockchain.headers.subscribe` notification before every reply.
    pub notify: bool,
    pub hook: Option<Hook>,
    pub calls: Vec<(String, Value)>,
    pub out: VecDeque<String>,
}

impl FakeServer {
    pub fn new(state: &Value) -> FakeServer {
        FakeServer {
            state: state.clone(),
            v16: false,
            notify: false,
            hook: None,
            calls: Vec::new(),
            out: VecDeque::new(),
        }
    }

    pub fn with_hook(mut self, h: impl FnMut(&str, &Value, &mut Value) + 'static) -> Self {
        self.hook = Some(Box::new(h));
        self
    }

    fn headers(&self) -> Vec<String> {
        self.state["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().to_string())
            .collect()
    }

    fn answer(&self, method: &str, p: &Value) -> Result<Value, String> {
        let hs = self.headers();
        Ok(match method {
            "server.version" => json!(["FakeServer 1.0", if self.v16 { "1.6" } else { "1.4" }]),
            "blockchain.headers.subscribe" => {
                json!({"height": hs.len() - 1, "hex": hs.last().unwrap()})
            }
            "blockchain.block.headers" => {
                let start = p[0].as_u64().unwrap() as usize;
                let count = p[1].as_u64().unwrap() as usize;
                let got: Vec<&String> = hs.iter().skip(start).take(count.min(2016)).collect();
                if self.v16 {
                    json!({"count": got.len(), "headers": got, "max": 2016})
                } else {
                    let hex: String = got.iter().map(|s| s.as_str()).collect();
                    json!({"count": got.len(), "hex": hex, "max": 2016})
                }
            }
            "blockchain.scripthash.get_history" => {
                let h = self.state["history"]
                    .get(p[0].as_str().unwrap())
                    .cloned()
                    .unwrap_or(json!([]));
                if self.v16 {
                    json!({ "history": h })
                } else {
                    h
                }
            }
            "blockchain.transaction.get" => self.state["txs"]
                .get(p[0].as_str().unwrap())
                .cloned()
                .ok_or("unknown tx")?,
            "blockchain.transaction.get_merkle" => self.state["merkle"]
                .get(p[0].as_str().unwrap())
                .cloned()
                .ok_or("not confirmed")?,
            "blockchain.transaction.broadcast" => {
                if let Some(err) = self.state.get("broadcast_error").and_then(Value::as_str) {
                    return Err(err.to_string());
                }
                let raw_hex = p
                    .get(0)
                    .and_then(Value::as_str)
                    .ok_or("missing raw tx hex")?;
                let raw = aegis_chain::from_hex(raw_hex).ok_or("bad raw tx hex")?;
                let tx =
                    aegis_check::tx::parse_tx(&raw, true).map_err(|e| format!("bad tx: {e:?}"))?;
                json!(aegis_chain::hash_to_display_hex(&tx.txid()))
            }
            _ => return Err(format!("unknown method {method}")),
        })
    }
}

impl Transport for FakeServer {
    fn send(&mut self, line: &str) -> Result<(), Error> {
        let req: Value = serde_json::from_str(line).expect("client sent JSON");
        assert_eq!(req["jsonrpc"], "2.0");
        let id = req["id"].clone();
        let method = req["method"].as_str().unwrap().to_string();
        let params = req["params"].clone();
        self.calls.push((method.clone(), params.clone()));
        let reply = match self.answer(&method, &params) {
            Ok(mut r) => {
                if let Some(h) = self.hook.as_mut() {
                    h(&method, &params, &mut r);
                }
                json!({"jsonrpc": "2.0", "id": id, "result": r})
            }
            Err(m) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": 1, "message": m}}),
        };
        if self.notify {
            let hs = self.headers();
            self.out.push_back(
                json!({"jsonrpc": "2.0", "method": "blockchain.headers.subscribe",
                       "params": [{"height": hs.len() - 1, "hex": hs.last().unwrap()}]})
                .to_string(),
            );
        }
        self.out.push_back(reply.to_string());
        Ok(())
    }

    fn recv(&mut self, _max: usize) -> Result<String, Error> {
        self.out
            .pop_front()
            .ok_or_else(|| Error::Transport("no reply".into()))
    }
}

pub fn hex(s: &str) -> Vec<u8> {
    aegis_chain::from_hex(s).unwrap()
}
