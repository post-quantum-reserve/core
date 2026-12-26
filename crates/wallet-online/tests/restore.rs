//! The commands against a node of the local test network, through its real server: a restore on a
//! clean machine finds every coin (item T6 of the testnet work list), and a payment arrives.

use core_types::codec::{txid, Block, Transaction, Wire};
use core_types::u256::U256;
use core_types::Hash32;
use devnet::genesis::{genesis_block, GENESIS_ID};
use devnet::rules::regtest;
use node::chain::ChainStore;
use node::fs::DirFs;
use node::index::MemoryIndex;
use node::rules::Rules;
use node::spending::Spending;
use node_rpc::client::call;
use node_rpc::hex::Hex;
use node_rpc::jsonrpc::{result, Params, RpcError, Service};
use node_rpc::mining::solve;
use node_rpc::server::Server;
use node_rpc::service::Node;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::Arc;
use wallet::file::to_hex;
use wallet::tagged_sha3;
use wallet::text::{coins_text, Address};

/// A directory for the test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("pqr-restore-{}", std::process::id()));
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

type TestNode = Node<DirFs, MemoryIndex, Rules<Spending>>;

/// What a method answers instead of the truth: a result, or an error code and message.
type Fault = (&'static str, Result<Value, (i32, &'static str)>);

/// A node with these faults.
struct Faulty(Arc<TestNode>, Vec<Fault>);

impl Service for Faulty {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        match self.1.iter().find(|(name, _)| *name == method) {
            Some((_, Ok(answer))) => result(answer),
            Some((_, Err((code, message)))) => Err(RpcError::new(*code, *message)),
            None => self.0.call(method, params),
        }
    }
}

const REFUSES: Fault = (
    "sendtransaction",
    Err((RpcError::TRANSACTION_REFUSED, "not today")),
);

/// A node whose tip is another one at each page of the waiting transactions.
struct Restless(AtomicU8);

impl Service for Restless {
    fn call(&self, method: &str, _: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        assert_eq!(method, "getpending");
        let tip = to_hex(&[self.0.fetch_add(1, Ordering::Relaxed); 32]);
        result(&json!({ "tip": tip, "transactions": [], "next": 5 }))
    }
}

/// A node that asks for 1,000 more for each block, and refuses payments.
struct Rising(Arc<TestNode>);

impl Service for Rising {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        #[derive(Deserialize)]
        struct Within {
            blocks: u64,
        }
        match method {
            "getfeerate" => {
                let within: Within = params.read()?;
                result(&json!({ "rate": 1_000 * within.blocks }))
            }
            "sendtransaction" => Err(RpcError::new(RpcError::TRANSACTION_REFUSED, "not today")),
            _ => self.0.call(method, params),
        }
    }
}

/// Serves on a free port until the test ends.
fn serve<S: Service + Send + 'static>(service: Arc<S>) -> SocketAddr {
    let server = Server::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let address = server.address().unwrap();
    std::thread::spawn(move || server.serve(service));
    address
}

fn new_node(dir: &Path) -> TestNode {
    std::fs::create_dir(dir).unwrap();
    let fs = DirFs::open(dir).unwrap();
    let (index, rules) = (MemoryIndex::default(), regtest(Spending::REAL));
    let genesis = genesis_block().unwrap();
    let store = ChainStore::open(fs, 1 << 24, index, rules, GENESIS_ID, &genesis).unwrap();
    Node::new("regtest", GENESIS_ID, store, || 1_798_070_400)
}

#[derive(Deserialize)]
struct Template {
    reward_atoms: u64,
    target: Hex<Hash32>,
    block: Hex<Vec<u8>>,
}

/// Mines one block and returns its reward.
fn mine(node: SocketAddr, payee: Hash32) -> u64 {
    let payee = json!({ "locking_digest": Hex(payee) });
    let mut template: Template = call(node, "getblocktemplate", payee).unwrap();
    let target = U256::from_be_bytes(&template.target.0);
    assert!(solve(&mut template.block.0, &target, 10_000));
    let block = json!({ "block": template.block });
    let submitted: Value = call(node, "submitblock", block).unwrap();
    assert_eq!(submitted["status"], "active");
    template.reward_atoms
}

type Run = fn(&[String], &mut dyn std::io::BufRead, &mut dyn std::io::Write) -> Result<(), String>;

fn run(program: Run, args: &[&str], input: &str) -> Result<String, String> {
    let args: Vec<String> = args.iter().map(|&arg| arg.to_owned()).collect();
    let mut output = Vec::new();
    program(&args, &mut input.as_bytes(), &mut output)?;
    Ok(String::from_utf8(output).unwrap())
}

const STRANGER: Hash32 = [0x33; 32];

#[test]
fn a_restored_wallet_finds_its_coins_and_pays() {
    let dir = Dir::new();
    let service = Arc::new(new_node(&dir.0.join("node")));
    let refusing = serve(Arc::new(Faulty(service.clone(), vec![REFUSES])));
    let node = serve(service.clone());
    let offline = |args: &[&str], input: &str| run(wallet::cli::run, args, input).unwrap();
    let at = |node: SocketAddr, args: &[&str], input: &str| {
        let port = node.port().to_string();
        let args = [args, &["--port", &port]].concat();
        run(wallet_online::run, &args, input)
    };
    let online = |args: &[&str]| at(node, args, "").unwrap();
    let genesis = to_hex(&GENESIS_ID);
    let (lost, restored, other) = (dir.file("lost"), dir.file("restored"), dir.file("other"));
    for wallet in [&lost, &other] {
        let network = ["--network", "regtest", "--genesis", &genesis];
        offline(&[&["new", wallet][..], &network].concat(), "");
    }
    let address = |wallet: &str, options: &[&str]| -> String {
        let args = [&["address", wallet], options].concat();
        offline(&args, "").trim().to_owned()
    };

    // Coins on every branch of every scheme, at the ends of what is searched. Index 38 comes
    // before 19, without which it is out of reach.
    let mut coins = Vec::new();
    for options in [
        &["--index", "38", "--scheme", "sha2"][..],
        &["--index", "19", "--scheme", "sha2"],
        &["--index", "0", "--scheme", "sha2"],
        &["--index", "19", "--scheme", "sha2", "--change"],
        &["--index", "0"],
        &["--index", "1", "--change"],
    ] {
        let to: Address = address(&lost, options).parse().unwrap();
        coins.push(mine(node, to.locking_digest));
    }
    // Further than the usual search goes.
    let far = address(&other, &["--index", "20", "--scheme", "sha2"]);
    let far = mine(node, far.parse::<Address>().unwrap().locking_digest);
    // The coins of the blocks 1 to 4 can be spent in block 724.
    for _ in 8..=723 {
        mine(node, STRANGER);
    }

    // A clean machine knows the recovery text, the genesis ID and the node, and nothing else.
    let text = offline(&["backup", &lost], "");
    std::fs::remove_file(&lost).unwrap();
    offline(&["restore", &restored, "--genesis", &genesis], &text);
    let balance = |height: u32, [ready, mined, coming]: [&[u64]; 3]| {
        let total = |coins: &[u64]| {
            let atoms = coins_text(coins.iter().sum());
            format!("{atoms} in {} coin(s)", coins.len())
        };
        format!(
            "Height   {height}\nReady    {}\nMined    {}, less than 720 blocks ago\n\
             Coming   {}, in payments that wait for a block\n",
            total(ready),
            total(mined),
            total(coming)
        )
    };
    assert_eq!(
        online(&["balance", &restored]),
        balance(723, [&coins[..4], &coins[4..], &[]])
    );

    let to = address(&other, &[]);
    let (first, second) = (dir.file("first"), dir.file("second"));
    let (never, last) = (dir.file("never"), dir.file("last"));
    let send = |node, amount: &str, options: &[&str]| {
        let payment = ["send", &restored, &to, amount, "--fee", "0.0002"];
        at(node, &[&payment[..], options].concat(), "yes\n")
    };
    // A node that asks for 5,000 gets five times the lowest fee, and more than 100 times nothing.
    let asks = |rate: u64| {
        let faults = vec![("getfeerate", Ok(json!({ "rate": rate }))), REFUSES];
        let node = serve(Arc::new(Faulty(service.clone(), faults)));
        let file = dir.file(&format!("rate-{rate}"));
        let args = ["send", &restored, &to, "10", "--out", &file, "--yes"];
        let mut output = Vec::new();
        let port = node.port().to_string();
        let args = [&args[..], &["--port", &port]].concat();
        let args: Vec<_> = args.into_iter().map(str::to_owned).collect();
        let error = wallet_online::run(&args, &mut &b""[..], &mut output).unwrap_err();
        (
            String::from_utf8(output).unwrap(),
            error,
            Path::new(&file).exists(),
        )
    };
    for (rate, fee) in [(5_000, "0.00084500"), (100_000, "0.01690000")] {
        let (output, _, _) = asks(rate);
        assert!(output.contains(&format!("Fee      {fee} CTN")), "{output}");
    }
    let rising = serve(Arc::new(Rising(service.clone())));
    let port = rising.port().to_string();
    for (options, fee) in [(&[][..], "0.00050700"), (&["--within", "7"], "0.00118300")] {
        let file = dir.file(fee);
        let args = [
            "send", &restored, &to, "10", "--out", &file, "--yes", "--port", &port,
        ];
        let args = [&args[..], options].concat();
        let args: Vec<_> = args.into_iter().map(str::to_owned).collect();
        let mut output = Vec::new();
        wallet_online::run(&args, &mut &b""[..], &mut output).unwrap_err();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains(&format!("Fee      {fee} CTN")), "{output}");
    }
    let (output, error, signed) = asks(100_001);
    assert!(output.is_empty() && !signed, "{output}");
    assert!(
        error.contains("more than 100 times the lowest fee"),
        "{error}"
    );
    // The first try waits when the next one takes its place, and pays the default fee: 16,900 for
    // two inputs and two outputs. The next one pays for both.
    let early = dir.file("early");
    let payment = ["send", &restored, &to, "10", "--out", &early, "--yes"];
    let sent = online(&payment);
    assert!(sent.contains("Fee      0.00016900 CTN"), "{sent}");
    let payment = ["send", &restored, &to, "10.5", "--out", &first];
    let sent = at(
        node,
        &[&payment[..], &["--instead-of", &early]].concat(),
        "yes\n",
    );
    let sent = sent.unwrap();
    let info: Value = call(node, "getchaininfo", json!({})).unwrap();
    assert_eq!(info["pending_transactions"], 1);
    // It spends the two largest coins, which are the oldest ones.
    let change = coins[0] + coins[1] - 1_050_033_800;
    for line in [
        format!("Pays     10.50000000 CTN to {to}"),
        format!(
            "Change   {} back to this wallet, shake change key 2",
            coins_text(change)
        ),
        "Leaves   10.50033800 CTN in total, with 1 payment(s)".into(),
        "Type yes to sign: Signed.".into(),
    ] {
        assert!(sent.lines().any(|l| l == line), "{line}\n{sent}");
    }
    let text = std::fs::read_to_string(&first).unwrap();
    let transaction = json!({ "transaction": text.trim() });
    let known: Value = call(node, "sendtransaction", transaction).unwrap();
    let id = known["txid"].as_str().unwrap();
    let waiting = sent.lines().last().unwrap();
    assert_eq!(waiting, format!("Waiting for a block: {id}"));
    // Submitting it again is harmless.
    assert_eq!(online(&["submit", &first]).trim(), waiting);

    // This one never gets to the node. The wallet says how to pay anew without paying twice.
    let error = send(refusing, "9", &["--out", &never]).unwrap_err();
    for part in [
        "refuses the payment, which is in no block: not today",
        &format!("still in {never} and can go through at any time"),
        &format!("--instead-of {never},"),
    ] {
        assert!(error.contains(part), "{error}");
    }
    // Faults of the node are not refusals, and nothing it says is taken for a proof.
    let other_id = json!({ "txid": to_hex(&STRANGER), "fee_atoms": 7 });
    let damaged = json!({ "id": to_hex(&GENESIS_ID), "block": "00" });
    for (faults, reason) in [
        (
            vec![("sendtransaction", Err((RpcError::INTERNAL, "disk full")))],
            "disk full (code -32603)",
        ),
        (
            vec![("sendtransaction", Ok(other_id))],
            "the node answered for another payment",
        ),
        (
            vec![REFUSES, ("getchaininfo", Ok(json!({ "height": 724 })))],
            "the node does not give block 724",
        ),
        (
            vec![REFUSES, ("getblock", Ok(damaged))],
            "block 0 from the node is damaged",
        ),
    ] {
        let node = serve(Arc::new(Faulty(service.clone(), faults)));
        let error = at(node, &["submit", &never], "").unwrap_err();
        assert!(error.starts_with(reason), "{error}");
        assert!(error.contains(&format!("still in {never}")), "{error}");
    }

    let tip = to_hex(&GENESIS_ID);
    for (answer, reason) in [
        (
            json!({ "tip": tip, "transactions": ["00"], "next": null }),
            "a waiting transaction",
        ),
        (
            json!({ "tip": tip, "transactions": [], "next": 5 }),
            "repeats",
        ),
    ] {
        let faults = vec![("getpending", Ok(answer))];
        let node = serve(Arc::new(Faulty(service.clone(), faults)));
        let error = at(node, &["balance", &restored], "").unwrap_err();
        assert!(error.contains(reason), "{error}");
    }

    let restless = serve(Arc::new(Restless(AtomicU8::new(0))));
    let error = at(restless, &["balance", &restored], "").unwrap_err();
    assert!(error.contains("the chain kept changing"), "{error}");

    let replace = ["--out", &second, "--instead-of", &never];
    let sent = send(node, "11", &replace).unwrap();
    let waiting = sent.lines().last().unwrap();
    let second_id = waiting.strip_prefix("Waiting for a block: ").unwrap();
    let changes = [change, coins[2] + coins[3] - 1_100_020_000];
    assert_eq!(
        online(&["balance", &restored]),
        balance(723, [&[], &coins[4..], &changes])
    );

    mine(node, STRANGER);
    assert_eq!(
        online(&["balance", &other, "--gap", "21"]),
        balance(724, [&[1_050_000_000, 1_100_000_000], &[far], &[]])
    );
    // The node refuses a payment that is in a block. For the wallet it is paid.
    for _ in 0..2 {
        let paid = format!("Paid in block 724: {id}\n");
        assert_eq!(online(&["submit", &first]), paid);
        mine(node, STRANGER);
    }
    // So it cannot be replaced any more.
    let replace = ["--out", &last, "--instead-of", &first];
    let error = send(node, "9", &replace).unwrap_err();
    assert!(error.contains("a new one could pay twice"), "{error}");
    // This one lost its coins to its replacement, so the payee has been paid.
    let error = at(node, &["submit", &never], "").unwrap_err();
    assert!(error.starts_with("Not paid: "), "{error}");
    let by =
        format!("Block 724 contains another payment that spent a coin of this one: {second_id}\n");
    let advice = "If both were meant to pay the same thing, for example because one was sent \
                  instead of the other, the other one has paid it, so do not pay anew. Otherwise you \
                  can pay anew";
    for part in [&by, advice] {
        assert!(error.contains(part), "{error}");
    }

    // Without an answer the wallet cannot know, so it says so and warns.
    let error = run(wallet_online::run, &["submit", &never, "--port", "1"], "").unwrap_err();
    for part in ["the node cannot be used", "Submit that file again."] {
        assert!(error.contains(part), "{error}");
    }

    // All coins but one CTN, also the far one, with the default fee and without a question. The fee
    // is for three inputs and two outputs.
    let all = coins_text(1_050_000_000 + 1_100_000_000 + far - 100_000_000);
    let all = all.trim_end_matches(" CTN");
    let to = address(&restored, &["--index", "2"]);
    let options = ["--out", &last, "--gap", "21", "--scheme", "sha2", "--yes"];
    let sent = online(&[&["send", &other, &to, all][..], &options].concat());
    for line in [
        "Change   0.99975170 CTN back to this wallet, sha2 change key 0",
        "Fee      0.00024830 CTN",
    ] {
        assert!(sent.lines().any(|l| l == line), "{sent}");
    }
    let next = online(&["receive", &other, "--scheme", "sha2"]);
    assert_eq!(next.trim(), address(&other, &["--scheme", "sha2"]));
    let next = online(&["receive", &other]);
    assert_eq!(next.trim(), address(&other, &["--index", "1"]));
}

#[test]
fn wrong_arguments_are_refused() {
    let dir = Dir(std::env::temp_dir().join(format!("pqr-online-{}", std::process::id())));
    std::fs::create_dir(&dir.0).unwrap();
    let wallet = dir.file("wallet");
    let new = ["new", &wallet, "--network", "regtest", "--genesis"];
    let genesis = to_hex(&GENESIS_ID);
    run(wallet::cli::run, &[&new[..], &[&genesis]].concat(), "").unwrap();
    let damaged = dir.file("damaged");
    std::fs::write(&damaged, "00ff\n").unwrap();
    // A transaction that pays a miner is not a payment.
    let mined = dir.file("mined");
    let genesis = Block::decode(&genesis_block().unwrap()).unwrap();
    std::fs::write(&mined, to_hex(&genesis.txs.as_slice()[0].encode())).unwrap();
    let regtest = "rpqr1qqenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxlfpl3f";
    let testnet = "tpqr1qqnpsdkxj7lshxm6knc3hx6p4prjghnahghgtxqvc26a640cdcls6f5ccdn";
    for (args, error) in [
        (&[][..], "pqr-wallet-online"),
        (&["spend"], "no command spend"),
        (&["balance", &wallet, "--port", "65536"], "--port needs"),
        // Nothing listens on port 1.
        (
            &["balance", &wallet, "--port", "1"],
            "the node cannot be used",
        ),
        (&["balance"], "exactly: the wallet file"),
        (&["balance", &wallet, "--gap", "19"], "--gap needs"),
        (&["send", &wallet, regtest, "1"], "--out is missing"),
        (
            &["send", &wallet, regtest, "--out", "x"],
            "exactly: the wallet file, the address",
        ),
        (
            &["send", &wallet, regtest, "1,5", "--out", "x"],
            "1,5 is not an amount",
        ),
        (
            &["send", &wallet, regtest, "1", "--out", "x", "--fee", "-1"],
            "-1 is not an amount",
        ),
        (
            &["send", &wallet, testnet, "1", "--out", "x"],
            "it belongs to another network",
        ),
        (&["submit", &wallet], "not hexadecimal"),
        (&["submit", &damaged], "is not a payment"),
        (&["submit", &mined], "is not a payment"),
        (
            &[
                "send",
                &wallet,
                regtest,
                "1",
                "--out",
                "x",
                "--instead-of",
                &damaged,
            ],
            "is not a payment",
        ),
    ] {
        let refusal = run(wallet_online::run, args, "").unwrap_err();
        assert!(refusal.contains(error), "{args:?}: {refusal}");
    }
}

/// Paying anew instead of a payment that never arrived must not take back another one that waits.
#[test]
fn paying_anew_leaves_other_payments_alone() {
    let name = format!("pqr-instead-{}", std::process::id());
    let dir = Dir(std::env::temp_dir().join(name));
    std::fs::create_dir(&dir.0).unwrap();
    let service = Arc::new(new_node(&dir.0.join("node")));
    let refusing = serve(Arc::new(Faulty(service.clone(), Vec::from([REFUSES]))));
    let node = serve(service);
    let offline = |args: &[&str]| run(wallet::cli::run, args, "").unwrap();
    let genesis = to_hex(&GENESIS_ID);
    let new_wallet = |name: &str| {
        let file = dir.file(name);
        offline(&["new", &file, "--network", "regtest", "--genesis", &genesis]);
        let address = offline(&["address", &file]).trim().to_owned();
        (file, address)
    };
    let (me, mine_at) = new_wallet("me");
    let ((_, alice), (_, bob)) = (new_wallet("alice"), new_wallet("bob"));
    for _ in 0..3 {
        mine(node, mine_at.parse::<Address>().unwrap().locking_digest);
    }
    for _ in 0..720 {
        mine(node, STRANGER);
    }
    let pay = |node: SocketAddr, to: &str, out: &str, more: &[&str]| {
        let port = node.port().to_string();
        let args = ["send", &me, to, "3", "--out", out, "--yes", "--port", &port];
        run(wallet_online::run, &[&args[..], more].concat(), "")
    };
    let [first, second, third] = ["first", "second", "third"].map(|name| dir.file(name));
    let waiting = || {
        let answer: Value = call(node, "getpending", json!({})).unwrap();
        answer["transactions"].as_array().unwrap().clone()
    };

    // The payment to Alice does not arrive. The one to Bob waits, with the same coin.
    pay(refusing, &alice, &first, &["--fee", "0.0001794"]).unwrap_err();
    pay(node, &bob, &second, &[]).unwrap();
    let to_bob = waiting();
    assert_eq!(to_bob.len(), 1);
    let bytes: Hex<Vec<u8>> = serde_json::from_value(to_bob[0].clone()).unwrap();
    let paid = Transaction::decode(&bytes.0).unwrap();
    let id = to_hex(&txid(&tagged_sha3, paid.base()));
    // Submitting Alice's again must not cancel Bob's.
    let port = node.port().to_string();
    let error = run(wallet_online::run, &["submit", &first, "--port", &port], "").unwrap_err();
    assert!(waiting() == to_bob, "{error}");
    assert!(error.starts_with("Not submitted: "), "{error}");
    for part in [
        &format!("spends the same coin: {id}\n"),
        &format!("still in {first} and can go through"),
    ] {
        assert!(error.contains(part), "{error}");
    }
    // Alice's again, as the program says. It may refuse, but Bob's payment has to stay.
    let answer = pay(node, &alice, &third, &["--instead-of", &first]);
    assert!(waiting() == to_bob, "{answer:?}");
    let error = answer.unwrap_err();
    assert!(
        error.starts_with("This would also cancel another payment"),
        "{error}"
    );
    assert!(error.contains(&format!("for a block: {id}\n")), "{error}");
    // Bob's payment itself can be replaced.
    pay(node, &bob, &third, &["--instead-of", &second]).unwrap();
    assert_eq!(waiting().len(), 1);
    assert!(waiting() != to_bob);
}

/// Counts the blocks that are asked for.
struct Counting(Arc<TestNode>, AtomicU32);

impl Service for Counting {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        if method == "getblock" {
            self.1.fetch_add(1, Ordering::Relaxed);
        }
        self.0.call(method, params)
    }
}

/// The saved scan makes commands fast and never changes what they say.
#[test]
fn a_saved_scan_changes_only_the_speed() {
    let name = format!("pqr-saved-{}", std::process::id());
    let dir = Dir(std::env::temp_dir().join(name));
    std::fs::create_dir(&dir.0).unwrap();
    let genesis = to_hex(&GENESIS_ID);
    let offline = |args: &[&str], input: &str| run(wallet::cli::run, args, input).unwrap();
    let (me, copy) = (dir.file("me"), dir.file("copy"));
    let network = ["--network", "regtest", "--genesis", &genesis];
    offline(&[&["new", &me][..], &network].concat(), "");
    let text = offline(&["backup", &me], "");
    let restore = |file: &str| offline(&["restore", file, "--genesis", &genesis], &text);
    restore(&copy);
    let key = |index: &str| -> Hash32 {
        let address = offline(&["address", &me, "--index", index], "");
        address.trim().parse::<Address>().unwrap().locking_digest
    };
    let (scan, scan_copy) = (format!("{me}.scan"), format!("{copy}.scan"));
    let new = format!("{scan}.new");

    // Two nodes that agree about the blocks 1 to 5. The second one has the longer chain.
    let services = ["one", "two"].map(|name| {
        let node = Arc::new(new_node(&dir.0.join(name)));
        Arc::new(Counting(node, AtomicU32::new(0)))
    });
    let [one, two] = services.each_ref().map(|service| serve(service.clone()));
    for to in [key("0"), STRANGER, STRANGER, STRANGER, STRANGER] {
        mine(one, to);
    }
    for height in 1..=5 {
        let block: Value = call(one, "getblock", json!({ "height": height })).unwrap();
        let block = json!({ "block": block["block"] });
        let _: Value = call(two, "submitblock", block).unwrap();
    }
    mine(one, key("1"));
    mine(two, STRANGER);
    mine(two, key("0"));

    let at = |node: SocketAddr, command: &str, wallet: &str| {
        let count = || {
            let all = services.iter().map(|s| s.1.load(Ordering::Relaxed));
            all.sum::<u32>()
        };
        let before = count();
        let port = node.port().to_string();
        let said = run(wallet_online::run, &[command, wallet, "--port", &port], "");
        (said.unwrap(), count() - before)
    };
    // What a wallet says that has only just been restored.
    let truth = [one, two].map(|node| {
        let _ = std::fs::remove_file(&scan_copy);
        at(node, "balance", &copy).0
    });
    assert!(truth[0].starts_with("Height   6\n") && truth[0].contains("in 2 coin(s)"));
    assert!(truth[1].starts_with("Height   7\n") && truth[1].contains("in 2 coin(s)"));

    // Blocks 0 to 6 and the question for the next one, and then only the last two of these.
    assert_eq!(at(one, "balance", &me), (truth[0].clone(), 8));
    assert_eq!(at(one, "balance", &me), (truth[0].clone(), 2));
    let sound = std::fs::read(&scan).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&scan).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Block 6 is another one there. Block 5 is the same, and 6, 7 and 8 come after it.
    assert_eq!(at(two, "balance", &me), (truth[1].clone(), 5));
    // Key 1 is used only in the first node's chain.
    for (node, next) in [(one, "2"), (two, "1")] {
        let next = offline(&["address", &me, "--index", next], "");
        assert_eq!(at(node, "receive", &me).0, next);
    }

    // An outdated file is as good as before.
    std::fs::write(&scan, &sound).unwrap();
    assert_eq!(at(two, "balance", &me), (truth[1].clone(), 5));
    // A damaged one is replaced, and what an interrupted command left is no obstacle.
    let mut damaged = sound.clone();
    damaged[sound.len() / 2] ^= 1;
    std::fs::write(&scan, &damaged).unwrap();
    std::fs::write(&new, &sound[..100]).unwrap();
    assert_eq!(at(one, "balance", &me), (truth[0].clone(), 8));
    assert_eq!(at(one, "balance", &me), (truth[0].clone(), 2));
    assert!(!Path::new(&new).exists());

    // Another wallet can have the name of either file, and nothing may destroy its seed.
    for name in [&scan, &new] {
        std::fs::remove_file(&scan).unwrap();
        restore(name);
        let seed = std::fs::read(name).unwrap();
        assert_eq!(at(one, "balance", &me), (truth[0].clone(), 8));
        assert!(std::fs::read(name).unwrap() == seed);
        assert!(!Path::new(if name == &scan { &new } else { &scan }).exists());
        std::fs::remove_file(name).unwrap();
        std::fs::write(&scan, &sound).unwrap();
    }

    // Another wallet under the old name does not take over the old one's coins.
    std::fs::remove_file(&me).unwrap();
    offline(&[&["new", &me][..], &network].concat(), "");
    let (empty, read) = at(one, "balance", &me);
    assert!(
        empty.contains("Mined    0.00000000 CTN in 0 coin(s)"),
        "{empty}"
    );
    assert_eq!(read, 8);
}
