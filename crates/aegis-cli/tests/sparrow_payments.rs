//! Payments built in the real Sparrow Wallet, read from its QR window and
//! recorded in `tests/data/sparrow_payments.json`, through `check` and
//! `confirm`. Sparrow puts the account's own `GLOBAL_XPUB` in every one.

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

fn recordings() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/sparrow_payments.json"
    );
    let doc: Value = serde_json::from_str(&fs::read_to_string(path).expect("data")).expect("json");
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
