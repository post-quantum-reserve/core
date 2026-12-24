//! Payments built in the real Sparrow Wallet, read from its QR window and
//! recorded in `tests/data/sparrow_payments.json`, through `check`,
//! `confirm`, `release` and `check-signed`. Sparrow puts the account's own
//! `GLOBAL_XPUB` in every one. `tests/data/signer_returns.json` holds what real
//! signer software returned for the rebuilt PSBTs, through `check-signed`.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use aegis_check::intake::without_account_xpub;
use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::rules::GlobalKey;
use aegis_cli::codec::{format_display_txid, load_input_bytes};
use aegis_cli::context::parse_context_json;
use serde_json::Value;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("aegis_sparrow_{name}_{}", std::process::id()));
        fs::create_dir_all(&p).expect("temp dir");
        Self(p)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("utf-8 path").to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn data(name: &str) -> Value {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&fs::read_to_string(path).expect("data")).expect("json")
}

fn recordings() -> Vec<Value> {
    let doc = data("sparrow_payments.json");
    let all = doc["recordings"].as_array().expect("recordings").clone();
    assert_eq!(all.len(), 4, "P2WPKH and P2TR, each as UR and as BBQr");
    all
}

fn frames(rec: &Value) -> String {
    let f: Vec<&str> = rec["frames"]
        .as_array()
        .expect("frames")
        .iter()
        .map(|f| f.as_str().expect("frame"))
        .collect();
    f.join("\n")
}

fn run(args: &[&str], stdin: &str) -> (Option<i32>, Vec<u8>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_aegis-cli"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("run");
    (
        out.status.code(),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_real_sparrow_payment_matches_and_is_rebuilt_without_the_account_key() {
    for rec in recordings() {
        let name = rec["name"].as_str().expect("name");
        let tmp = TempDir::new(name);
        let (ctx, state) = (tmp.file("ctx.json"), tmp.file("state.json"));
        fs::write(&ctx, rec["context"].to_string()).expect("ctx");
        let scan = frames(&rec);

        // What Sparrow showed does carry the field.
        let raw = load_input_bytes(scan.as_bytes()).expect("frames");
        let DecodeResult::Ok(p) = decode(&raw) else {
            panic!("{name}: unreadable");
        };
        assert!(p.global_keys.contains(&GlobalKey::Xpub), "{name}");
        assert_eq!(
            format_display_txid(&p.txid),
            rec["txid"].as_str().expect("txid"),
            "{name}"
        );

        let (code, out, err) = run(&["check", "--context", &ctx, "--psbt", "-"], &scan);
        assert_eq!(
            code,
            Some(0),
            "{name}: {}{err}",
            String::from_utf8_lossy(&out)
        );

        let args = [
            "confirm",
            "--context",
            &ctx,
            "--state",
            &state,
            "--psbt",
            "-",
            "--format",
            "raw",
        ];
        let (code, relay, err) = run(&args, &scan);
        assert_eq!(code, Some(0), "{name}: {err}");
        let DecodeResult::Ok(q) = decode(&relay) else {
            panic!("{name}: Relay PSBT unreadable");
        };
        assert_eq!(q.global_keys, [GlobalKey::UnsignedTx], "{name}");
        assert_eq!(q.txid, p.txid, "{name}");
    }
}

/// The file Sparrow gave is read again at `release`, a day after a new payee's
/// hold began, and as the approved PSBT at `check-signed`.
#[test]
fn a_held_sparrow_payment_is_released_and_its_signed_transaction_matches() {
    let recs = recordings();
    let signed: Vec<_> = recs.iter().filter(|r| r["signed"].is_string()).collect();
    assert_eq!(signed.len(), 2, "P2WPKH and P2TR");
    for rec in signed {
        let name = rec["name"].as_str().expect("name");
        let tmp = TempDir::new(&format!("held_{name}"));
        let (ctx, state, psbt) = (
            tmp.file("ctx.json"),
            tmp.file("state.json"),
            tmp.file("payment.txt"),
        );
        fs::write(&psbt, frames(rec)).expect("psbt");
        // The payee was enrolled an hour ago and cools off for a day.
        let mut c = rec["context"].clone();
        let now = c["now"].as_u64().expect("now");
        assert_eq!(c["payees"][0]["cooling_off"], 86_400, "{name}");
        c["payees"][0]["enrolled_at"] = (now - 3_600).into();
        fs::write(&ctx, c.to_string()).expect("ctx");
        let step = |cmd: &str| {
            let args = [
                cmd,
                "--context",
                &ctx,
                "--state",
                &state,
                "--psbt",
                &psbt,
                "--format",
                "raw",
            ];
            run(&args, "")
        };
        let (code, out, err) = step("confirm");
        assert_eq!(code, Some(2), "{name}: {err}");
        assert!(out.is_empty(), "{name}: no PSBT before the hold ends");

        for t in ["/now", "/chain/synced_at", "/chain/mtp"] {
            let v = c.pointer_mut(t).expect("time");
            *v = (v.as_u64().expect("seconds") + 2 * 86_400).into();
        }
        fs::write(&ctx, c.to_string()).expect("ctx");
        let (code, relay, err) = step("release");
        assert_eq!(code, Some(0), "{name}: {err}");
        let DecodeResult::Ok(q) = decode(&relay) else {
            panic!("{name}: Relay PSBT unreadable");
        };
        assert_eq!(q.global_keys, [GlobalKey::UnsignedTx], "{name}");

        let args = [
            "check-signed",
            "--context",
            &ctx,
            "--state",
            &state,
            "--approved-psbt",
            &psbt,
            "--signed",
            "-",
        ];
        let (code, _, err) = run(&args, rec["signed"].as_str().expect("signed"));
        assert_eq!(code, Some(0), "{name}: {err}");
    }
}

/// Against another enrolled account the field stays in the bytes, where the
/// rules hold on it (`tests/lean_vectors.rs` in aegis-check).
#[test]
fn the_field_stays_when_it_is_not_the_enrolled_accounts() {
    let recs = recordings();
    let account = |kind: &str| {
        let r = recs
            .iter()
            .find(|r| r["name"].as_str().is_some_and(|n| n.starts_with(kind)));
        let text = r.expect("recording")["context"].to_string();
        parse_context_json(&text)
            .expect("context")
            .enrollment
            .expect("enrollment")
    };
    let (segwit, taproot) = (account("p2wpkh"), account("p2tr"));
    for rec in &recs {
        let raw = load_input_bytes(frames(rec).as_bytes()).expect("frames");
        let is_segwit = rec["name"]
            .as_str()
            .is_some_and(|n| n.starts_with("p2wpkh"));
        let (own, other) = if is_segwit {
            (&segwit, &taproot)
        } else {
            (&taproot, &segwit)
        };
        assert!(without_account_xpub(own, &raw).len() < raw.len());
        assert_eq!(*without_account_xpub(other, &raw), raw[..]);
    }
}

/// The signers were shown exactly what `confirm` writes for Sparrow's PSBT,
/// and what they returned passes `check-signed`.
#[test]
fn real_signers_accept_the_rebuilt_psbt_and_their_answers_match() {
    let doc = data("signer_returns.json");
    let recs = recordings();
    let returns = doc["returns"].as_array().expect("returns");
    assert_eq!(returns.len(), 7);
    for script in ["p2wpkh", "p2tr"] {
        let approved = doc["approved"][script].as_str().expect("approved");
        let rec = recs
            .iter()
            .find(|r| r["name"] == format!("{script}-1-ur"))
            .expect("recording");
        let tmp = TempDir::new(&format!("returns_{script}"));
        let (ctx, state, psbt) = (
            tmp.file("ctx.json"),
            tmp.file("state.json"),
            tmp.file("approved.b64"),
        );
        fs::write(&ctx, rec["context"].to_string()).expect("ctx");
        fs::write(&psbt, approved).expect("psbt");
        let args = [
            "confirm",
            "--context",
            &ctx,
            "--state",
            &state,
            "--psbt",
            "-",
        ];
        let (code, relay, err) = run(&args, &frames(rec));
        assert_eq!(code, Some(0), "{script}: {err}");
        assert_eq!(String::from_utf8_lossy(&relay).trim(), approved, "{script}");

        // §3.1: a P2TR input goes out with WITNESS_UTXO alone.
        let raw = load_input_bytes(approved.as_bytes()).expect("base64");
        let DecodeResult::Ok(p) = decode(&raw) else {
            panic!("{script}: unreadable");
        };
        for i in &p.inputs {
            assert_eq!(i.non_witness_utxo.is_some(), script == "p2wpkh");
            assert!(i.witness_utxo.is_some());
        }

        for r in returns.iter().filter(|r| r["script"] == script) {
            let args = [
                "check-signed",
                "--context",
                &ctx,
                "--approved-psbt",
                &psbt,
                "--signed",
                "-",
            ];
            let (code, out, err) = run(&args, &frames(r));
            assert_eq!(code, Some(0), "{} {script}: {err}", r["program"]);
            assert!(!out.is_empty());
        }
    }
}
