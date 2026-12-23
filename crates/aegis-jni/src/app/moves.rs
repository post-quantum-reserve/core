//! Moving the coins off an address whose key is public (§4.6). The checker sees
//! an ordinary transfer to the owner's own wallet; what is particular to a move
//! is here.

use std::collections::BTreeSet;

use aegis_chain::exposure::addresses_to_avoid;
use aegis_chain::payment::{build_move, Move};
use aegis_check::address::{address, grouped};
use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::rules::OutPoint;
use serde_json::{json, Value};

use super::{decimal, parse_intended, App, Sink, MAX_SIGNER_BYTES, R};
use crate::codec::{hex, unhex, ChainInput, Extra};
use crate::describe;

/// Whether a build request, or the instruction of a check, is for a move.
pub(super) fn is_move(text: &str) -> bool {
    serde_json::from_str::<Value>(text).is_ok_and(|v| v.get("move").is_some())
}

/// The coins a PSBT spends.
fn spends(psbt: &[u8]) -> BTreeSet<OutPoint> {
    match decode(psbt) {
        DecodeResult::Ok(p) => p.inputs.iter().map(|i| i.prevout).collect(),
        _ => BTreeSet::new(),
    }
}

impl App {
    /// Build the unsigned PSBT of a move from `{"move": "<script>", "fee_rate":
    /// "<sat/vB>", "use_committed"}`. Changes nothing.
    ///
    /// The answer is `{"result": "ok", "psbt", "intended", "held_by"}` or
    /// `{"result": "error", "error", "held_by"}`. `intended` goes to
    /// [`App::check_as`] and [`App::confirm_as`]. `held_by` lists the payments
    /// whose coins the move would also take if the owner sets `use_committed`.
    pub fn build_move(&self, request: &str, chain: &ChainInput, now: u64) -> Value {
        let read = || -> R<Move> {
            let v: Value = serde_json::from_str(request).map_err(|e| e.to_string())?;
            let rate = v.get("fee_rate").and_then(Value::as_str).and_then(|r| decimal(r, 3)).filter(|r| *r > 0);
            Ok(Move {
                script: unhex(v.get("move").and_then(Value::as_str).ok_or("move: not a script")?)?,
                sat_per_kvb: rate.ok_or("Enter a fee rate in sat/vB, with at most three decimals.")?,
                use_committed: v.get("use_committed").and_then(Value::as_bool).ok_or("use_committed: not a boolean")?,
                max_signer_bytes: MAX_SIGNER_BYTES,
            })
        };
        let (ask, (snapshot, account, st)) = match read().and_then(|m| Ok((m, self.for_builder(chain, now)?))) {
            Ok(x) => x,
            Err(e) => return json!({"result": "error", "error": e, "held_by": []}),
        };
        let build = |ask: &Move| build_move(&snapshot, &account, &st, &self.public_keys, now, ask);
        let built = build(&ask);
        // Offer the coins of earlier payments only if they would move.
        let more = build(&Move { use_committed: true, ..ask.clone() }).map(|p| spends(&p)).unwrap_or_default();
        let now_spent = built.as_ref().map(|p| spends(p)).unwrap_or_default();
        let held = self.in_force(|a| a.inputs.iter().any(|i| more.contains(i) && !now_spent.contains(i)));
        let mut v = match &built {
            Ok(psbt) => json!({"result": "ok", "psbt": hex(psbt), "intended": {"move": true}}),
            Err(e) => json!({"result": "error", "error": describe::move_error(e)}),
        };
        v["held_by"] = json!(held);
        v
    }

    /// [`App::check`] with the instruction as the app holds it: empty, an
    /// intended payment, or `{"move": true}` for a move built on this phone. A
    /// move must have one output, to an address of the owner's that is still
    /// new (§3.5): since the build, the Receive screen may have given it out or a
    /// sync may have shown that it is paid or that its key is public.
    pub fn check_as(&self, psbt: &[u8], chain: &ChainInput, now: u64, instruction: &str) -> Value {
        if !is_move(instruction) {
            return match parse_intended(instruction) {
                Ok(i) => self.check(psbt, chain, now, i),
                Err(e) => json!({"decision": "HOLD", "findings": [e]}),
            };
        }
        let mut v = self.check(psbt, chain, now, None);
        if v["decision"] == "MATCH" {
            if let Err(why) = self.still_a_move(psbt, chain, &v) {
                v["decision"] = json!("HOLD");
                v["findings"] = json!([why]);
            }
        }
        v
    }

    /// [`App::confirm_shown`], with the instruction as for [`App::check_as`].
    pub fn confirm_as<S: Sink>(
        &mut self,
        sink: &mut S,
        psbt: &[u8],
        chain: &ChainInput,
        now: u64,
        instruction: &str,
        shown: &str,
    ) -> Value {
        if !is_move(instruction) {
            return match parse_intended(instruction) {
                Ok(i) => self.confirm_shown(sink, psbt, chain, now, i, Some(shown)),
                Err(e) => json!({"result": "error", "error": e}),
            };
        }
        let v = self.check_as(psbt, chain, now, instruction);
        if v["decision"] != "MATCH" {
            return json!({"result": "refused", "decision": v["decision"], "findings": v["findings"], "tampering": v["tampering"] == true});
        }
        self.confirm_shown(sink, psbt, chain, now, None, Some(shown))
    }

    fn still_a_move(&self, psbt: &[u8], chain: &ChainInput, summary: &Value) -> Result<(), &'static str> {
        let one_self = summary["outputs"].as_array().is_some_and(|o| matches!(&o[..], [o] if o["role"] == "self"));
        let DecodeResult::Ok(p) = decode(psbt) else {
            return Err(describe::NOT_A_MOVE);
        };
        let [to] = &p.outputs[..] else {
            return Err(describe::NOT_A_MOVE);
        };
        if !one_self {
            return Err(describe::NOT_A_MOVE);
        }
        let to = &to.txout.script;
        // Without the wallet's history nothing shows that the address is new.
        let seen = addresses_to_avoid(&self.snapshot(chain).ok_or(describe::NO_HISTORY)?, &[]);
        if self.state.given_out.contains(to) || self.public_keys.contains(to) || seen.contains(to) {
            return Err(describe::MOVE_ADDRESS_TAKEN);
        }
        Ok(())
    }

    /// Where an approved transfer to yourself goes, for the owner to compare
    /// with the signer's screen. Empty for a payment, whose payees
    /// `Extra::brief` has.
    pub(super) fn to_self(&self, x: &Extra) -> Vec<Value> {
        let (true, DecodeResult::Ok(p)) = (x.brief.is_empty(), decode(&x.psbt)) else {
            return Vec::new();
        };
        let line = |o: &aegis_check::rules::TxOut| {
            json!({"sats": o.value, "address": address(self.network(), &o.script).map(|a| grouped(&a))})
        };
        p.outputs.iter().map(|o| line(&o.txout)).collect()
    }
}
