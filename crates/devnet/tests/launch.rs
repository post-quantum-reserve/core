//! A rehearsed launch: the answer of `tools/genesis-beacon/launch.py` for real Bitcoin blocks and a
//! real drand round starts a node on the same genesis block, and a changed answer doesn't.
//! CI checks that the fixture is what the tool prints (`tools/genesis-beacon/test_launch.py`).

use devnet::launch::read;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};

const READY: &str = include_str!("fixtures/launch_ready.json");

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pqr-launch-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    fn rehearse(&self, answer: &str) -> Command {
        let file = self.0.join("answer.json");
        std::fs::write(&file, answer).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_pqr-devnet"));
        // Port 0: the system chooses a free one.
        command.arg("rehearse").arg(file).arg(self.chain()).arg("0");
        command
    }

    fn chain(&self) -> PathBuf {
        self.0.join("chain")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn changed(field: &str, value: Value) -> String {
    let mut answer: Value = serde_json::from_str(READY).unwrap();
    answer["genesis"][field] = value;
    answer.to_string()
}

fn pqr_devnet(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqr-devnet"));
    command.args(args);
    command
}

#[test]
fn a_node_starts_on_the_genesis_block_of_the_launch_tool() {
    let dir = Dir::new("ready");
    let mut node = dir.rehearse(READY).stdout(Stdio::piped()).spawn().unwrap();
    let lines = BufReader::new(node.stdout.take().unwrap()).lines();
    // "Listening on 127.0.0.1:<port>, height 0."
    let port = lines.map_while(Result::ok).find_map(|line| {
        let (address, _) = line.strip_prefix("Listening on ")?.split_once(',')?;
        Some(address.rsplit_once(':')?.1.to_owned())
    });
    let answers = port.map(|port| {
        // Any address of the local test network. A block shows that the chain can go on.
        let payee = "rpqr1qqenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxlfpl3f";
        let mined = pqr_devnet(&["mine", payee, "1", &port]).output();
        let info = pqr_devnet(&["call", "getchaininfo", "{}", &port]).output();
        (mined, info)
    });
    node.kill().unwrap();
    node.wait().unwrap();

    let (mined, info) = answers.unwrap();
    let mined = mined.unwrap();
    assert!(mined.status.success(), "{mined:?}");
    let info: Value = serde_json::from_slice(&info.unwrap().stdout).unwrap();
    let answer: Value = serde_json::from_str(READY).unwrap();
    assert_eq!(info["genesis_id"], answer["genesis"]["expected_genesis_id"]);
    assert_eq!(info["height"], json!(1));
}

#[test]
fn a_node_does_not_start_on_a_changed_answer() {
    let dir = Dir::new("changed");
    for (field, value) in [
        ("genesis_time", json!(1_713_579_657)),
        ("genesis_n_bits", json!(0x200f_ffff)),
        ("btc_hash", json!("00".repeat(32))),
        ("drand_randomness", json!("00".repeat(32))),
        ("expected_genesis_id", json!("00".repeat(32))),
    ] {
        let mut command = dir.rehearse(&changed(field, value));
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut node = command.spawn().unwrap();
        // A node that starts prints a line and then runs until it is stopped.
        let mut line = String::new();
        let mut stdout = BufReader::new(node.stdout.take().unwrap());
        stdout.read_line(&mut line).unwrap();
        let _ = node.kill();
        let output = node.wait_with_output().unwrap();
        assert_eq!(line, "", "{field}: the node started");
        assert!(!output.status.success(), "{field}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            error.contains("but the network expects"),
            "{field}: {error}"
        );
        assert!(!dir.chain().exists(), "{field}");
    }
}

#[test]
fn only_a_ready_answer_is_read() {
    assert!(read(READY).is_ok());
    let mut waiting: Value = serde_json::from_str(READY).unwrap();
    waiting["status"] = json!("wait");
    let refused = [
        (waiting.to_string(), "not ready"),
        (r#"{"status": "abort"}"#.to_owned(), "not ready"),
        (r#"{"status": "ready"}"#.to_owned(), "not ready"),
        (changed("extra", json!(1)), "unknown field"),
        (changed("btc_hash", json!("00")), "wrong length"),
        (changed("genesis_time", json!(-1)), "invalid value"),
        (
            changed("genesis_n_bits", json!(1u64 << 32)),
            "invalid value",
        ),
        (
            READY.replace("\"now\"", "\"status\": \"ready\", \"now\""),
            "duplicate field",
        ),
        (String::new(), "EOF"),
    ];
    for (answer, reason) in refused {
        let error = read(&answer).unwrap_err();
        assert!(error.contains(reason), "{reason}: {error}");
    }
}
