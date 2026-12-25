//! The commands, from a new wallet to a signed transaction and a restore from the recovery text.

mod support;

use core_types::codec::{
    Amount, BoundedVec, OutPoint, SchemeId, Spend, Spendable, Transaction, TxIn, TxOut, Wire,
};
use std::path::PathBuf;
use support::{hex, vectors};
use wallet::file::{from_hex, to_hex, Wallet};
use wallet::keys::{Branch, KeyPath, Network, Seed};
use wallet::request::{ChangeClaim, SigningRequest, Source};

/// A directory for one test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pqr-wallet-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], input: &str) -> Result<String, String> {
    let args: Vec<String> = args.iter().map(|&arg| arg.to_owned()).collect();
    let mut output = Vec::new();
    wallet::cli::run(&args, &mut input.as_bytes(), &mut output)?;
    Ok(String::from_utf8(output).unwrap())
}

const GENESIS: &str = "695dda9e6c8249f896a16ede50d7f8e5a5d261289547ece799537db77a2213b9";

#[test]
fn a_restored_wallet_has_the_same_addresses() {
    let dir = Dir::new("restore");
    let (first, second) = (dir.file("first"), dir.file("second"));
    let made = run(
        &["new", &first, "--network", "regtest", "--genesis", GENESIS],
        "",
    )
    .unwrap();
    assert!(made.contains("\nrpqr1"), "{made}");

    let text = run(&["backup", &first], "").unwrap();
    run(&["restore", &second, "--genesis", GENESIS], &text).unwrap();
    for options in [
        &["--count", "2"][..],
        &["--change", "--index", "4294967294"],
        &["--scheme", "sha2"],
    ] {
        let addresses = |file: &str| run(&[&["address", file][..], options].concat(), "").unwrap();
        assert_eq!(addresses(&first), addresses(&second));
    }
    assert_eq!(
        std::fs::read(&first).unwrap(),
        std::fs::read(&second).unwrap()
    );
}

#[test]
fn addresses_match_the_reference() {
    let dir = Dir::new("address");
    let file = dir.file("wallet");
    let text = vectors("seed")[0][2];
    run(&["restore", &file, "--genesis", GENESIS], text).unwrap();
    let key = |i: usize| format!("{}\n", vectors("key")[i][5]);
    let address = |options: &[&str]| run(&[&["address", &file], options].concat(), "").unwrap();
    assert_eq!(address(&[]), key(0));
    assert_eq!(address(&["--index", "1"]), key(1));
    assert_eq!(address(&["--count", "2"]), key(0) + &key(1));
    assert_eq!(address(&["--change"]), key(2));
    assert_eq!(address(&["--scheme", "sha2"]), key(3));
    assert_eq!(address(&["--count", "0"]), "");
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_a_wallet_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("mode");
    let file = dir.file("wallet");
    run(
        &["new", &file, "--network", "testnet", "--genesis", GENESIS],
        "",
    )
    .unwrap();
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_file_is_never_replaced() {
    let dir = Dir::new("replace");
    let file = dir.file("wallet");
    let new = ["new", &file, "--network", "testnet", "--genesis", GENESIS];
    run(&new, "").unwrap();
    let before = std::fs::read(&file).unwrap();
    assert!(run(&new, "").is_err());
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

#[test]
fn signing_shows_the_request_and_asks() {
    let dir = Dir::new("sign");
    let (file, request, out) = (dir.file("wallet"), dir.file("request"), dir.file("signed"));
    let [genesis] = vectors("genesis")[0][..] else {
        panic!("one genesis")
    };
    assert_eq!(genesis, GENESIS);
    run(
        &["restore", &file, "--genesis", GENESIS],
        vectors("seed")[0][2],
    )
    .unwrap();
    std::fs::write(&request, vectors("request")[0][0]).unwrap();

    let shown = run(&["show", &file, &request], "").unwrap();
    let expected = format!(
        "\
Network  testnet, genesis {GENESIS}
Pays     30.00000000 PQR to {}
Change   22.49000000 PQR back to this wallet, shake change key 0
Burns    0.00000001 PQR for ever, with the data \"6869\"
Fee      0.01000000 PQR
Spends   52.50000001 PQR from 2 input(s)
Valid    from height 1000
Valid    once every input has its required age, at most 720 blocks
Leaves   30.01000001 PQR in total, with 1 payment(s)
",
        wallet::text::Address {
            network: wallet::keys::Network::Testnet,
            locking_digest: [0x33; 32]
        }
    );
    assert_eq!(shown, expected);

    let sign = ["sign", &file, &request, "--out", &out];
    for answer in ["", "no\n", "y\n"] {
        assert_eq!(run(&sign, answer), Err("nothing was signed".into()));
        assert!(!std::path::Path::new(&out).exists());
    }
    let printed = run(&sign, "yes\n").unwrap();
    assert!(printed.starts_with(&expected), "{printed}");
    let signed = from_hex(std::fs::read_to_string(&out).unwrap().trim()).unwrap();
    assert_eq!(
        Transaction::decode(&signed)
            .unwrap()
            .witness()
            .as_slice()
            .len(),
        2
    );
}

/// A payment of 3 atoms on the other network, with change to a high SHA2 key and to a SHAKE key,
/// and no fee. The first input needs a higher age than the last one.
#[test]
fn a_regtest_request_is_shown_and_signed() {
    let wallet = Wallet {
        network: Network::Regtest,
        genesis_id: [5; 32],
        seed: Seed::from_bytes(&[6; 32]),
    };
    let path = |scheme, branch, index| KeyPath {
        scheme,
        branch,
        index,
    };
    let from = path(SchemeId::Shake128s, Branch::Receive, 0);
    let change = [
        path(SchemeId::Sha2_128s, Branch::Change, 300),
        path(SchemeId::Shake128s, Branch::Change, 1),
    ];
    let output = |atoms, locking_digest| Spendable {
        amount: Amount::new(atoms).unwrap(),
        locking_digest,
    };
    let own = |atoms, path| output(atoms, wallet.key(&path).locking_digest());
    let input = |vout, min_input_age_blocks| TxIn {
        prevout: OutPoint {
            txid: [1; 32],
            vout,
        },
        min_input_age_blocks,
    };
    let source = Source {
        spent: own(6, from),
        path: from,
    };
    let outputs = [
        own(4, change[0]),
        output(2, [0x33; 32]),
        own(5, change[1]),
        output(1, [0x33; 32]),
    ];
    let claims = [(0, change[0]), (2, change[1])];
    let request = SigningRequest {
        genesis_id: wallet.genesis_id,
        spend: Spend {
            min_spend_height: 1,
            inputs: BoundedVec::new(vec![input(0, 9), input(1, 0)]).unwrap(),
            outputs: BoundedVec::new(outputs.map(TxOut::Spendable).to_vec()).unwrap(),
        },
        sources: BoundedVec::new(vec![source; 2]).unwrap(),
        change: BoundedVec::new(
            claims
                .map(|(vout, path)| ChangeClaim { vout, path })
                .to_vec(),
        )
        .unwrap(),
    };

    let dir = Dir::new("regtest");
    let (file, requested, out) = (dir.file("wallet"), dir.file("request"), dir.file("signed"));
    std::fs::write(&file, wallet.to_text().unwrap().as_bytes()).unwrap();
    std::fs::write(&requested, to_hex(&request.encode())).unwrap();
    // The payee is the text of [0x33; 32] for regtest, from the Python reference.
    let expected = format!(
        "\
Network  regtest, genesis {}
Change   0.00000004 PQR back to this wallet, sha2 change key 300
Pays     0.00000002 PQR to {PAYEE}
Change   0.00000005 PQR back to this wallet, shake change key 1
Pays     0.00000001 PQR to {PAYEE}
Fee      0.00000000 PQR
Spends   0.00000012 PQR from 2 input(s)
Valid    from height 1
Valid    once every input has its required age, at most 9 blocks
Leaves   0.00000003 PQR in total, with 2 payment(s)
",
        "05".repeat(32)
    );
    // With --yes it does not ask.
    let printed = run(&["sign", &file, &requested, "--out", &out, "--yes"], "").unwrap();
    assert_eq!(printed, format!("{expected}Signed.\n"));
    // Signatures have no randomness, so the file must hold exactly these bytes.
    let signed = request.review(&wallet).unwrap().sign().unwrap();
    let written = std::fs::read_to_string(&out).unwrap();
    assert_eq!(written, format!("{}\n", to_hex(&signed.encode())));
}

const PAYEE: &str = "rpqr1qqenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxlfpl3f";

#[test]
fn a_wallet_of_another_chain_refuses_the_request() {
    let dir = Dir::new("chain");
    let (file, request) = (dir.file("wallet"), dir.file("request"));
    let other = "00".repeat(32);
    run(
        &["restore", &file, "--genesis", &other],
        vectors("seed")[0][2],
    )
    .unwrap();
    std::fs::write(&request, vectors("request")[0][0]).unwrap();
    let out = dir.file("signed");
    let error = run(&["sign", &file, &request, "--out", &out, "--yes"], "").unwrap_err();
    assert!(error.contains("another chain"), "{error}");
    assert!(!std::path::Path::new(&out).exists());
}

#[test]
fn wrong_arguments_and_files_are_refused() {
    let dir = Dir::new("wrong");
    let (file, big, largest) = (dir.file("wallet"), dir.file("big"), dir.file("largest"));
    run(
        &["restore", &file, "--genesis", GENESIS],
        vectors("seed")[0][2],
    )
    .unwrap();
    std::fs::write(&big, "0".repeat((1 << 20) + 1)).unwrap();
    std::fs::write(&largest, "0".repeat(1 << 20)).unwrap();
    let absent = dir.file("absent");
    for (args, input, error) in [
        (&[][..], "", "pqr-wallet"),
        (&["spend"], "", "no command spend"),
        (
            &["new", &absent, "--genesis", GENESIS],
            "",
            "--network is missing",
        ),
        (
            &["new", &absent, "--network", "mainnet", "--genesis", GENESIS],
            "",
            "testnet or regtest",
        ),
        (
            &["new", &absent, "--network", "testnet", "--genesis", "00"],
            "",
            "64 hexadecimal",
        ),
        (
            &["new", &absent, "--network", "testnet", "--genesis"],
            "",
            "needs a value",
        ),
        (
            &["restore", &absent, "--genesis", GENESIS],
            "tpqrseed1qqq",
            "typing error",
        ),
        (&["address", &absent], "", "absent"),
        (
            &["address", &file, "--index", "4294967296"],
            "",
            "--index needs a number",
        ),
        (
            &["address", &file, "--index", "4294967295", "--count", "2"],
            "",
            "no such keys",
        ),
        (
            &["address", &file, "--scheme", "ecdsa"],
            "",
            "shake or sha2",
        ),
        (&["address", &file, "--chagne"], "", "no option --chagne"),
        (
            &["address", &file, "--change", "--change"],
            "",
            "no option --change",
        ),
        (&["address", &file, "more"], "", "exactly: the wallet file"),
        (&["address"], "", "exactly: the wallet file"),
        (&["show", &file, &file], "", "not hexadecimal"),
        (&["show", &file, &big], "", "too large"),
        (&["show", &file, &largest], "", "not a request"),
        (&["show", &big, &file], "", "too large"),
    ] {
        let found = run(args, input).unwrap_err();
        assert!(found.contains(error), "{args:?}: {found}");
    }
    assert!(!std::path::Path::new(&absent).exists());
}

#[test]
fn a_changed_wallet_file_is_refused() {
    let seed = vectors("seed")[0][2];
    let good = format!("pqr-wallet 1\nseed {seed}\ngenesis {GENESIS}\n");
    let wallet = Wallet::from_text(&good).ok().unwrap();
    assert_eq!(wallet.genesis_id, hex(GENESIS));
    assert_eq!(*wallet.to_text().unwrap(), good);
    for bad in [
        String::new(),
        good.replace("wallet 1", "wallet 2"),
        good.replace("seed ", ""),
        good.replace("seed1qqqq", "seed1qqqp"),
        good.replace("genesis ", "genesis 0"),
        good.replace("695d", "695"),
        good.replace("695d", "695x"),
        format!("{good}more\n"),
        good.lines().take(2).collect::<Vec<_>>().join("\n"),
    ] {
        assert!(Wallet::from_text(&bad).is_err(), "{bad}");
    }
}
