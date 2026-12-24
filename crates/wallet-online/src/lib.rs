//! The commands of `pqr-wallet-online`: a wallet that asks a node on this computer
//! (`docs/wallet-format.md` §7).
//!
//! It is a program of its own so that the signer `pqr-wallet` contains no network code. Both use
//! the same wallet file, and every payment goes through the same review and signer.
#![forbid(unsafe_code)]

use core_types::codec::{txid, BaseTx, Block, Transaction, Wire};
use core_types::weight::W_MAX;
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::json;
use std::io::{BufRead, Write};
use std::net::{Ipv4Addr, SocketAddr};
use wallet::cli::{address_of, print, read_file, read_wallet, sign_reviewed, Args, Result};
use wallet::file::{from_hex, to_hex, Wallet};
use wallet::keys::{Branch, KeyPath};
use wallet::pay::pay;
use wallet::scan::{scan, Coin, Found, COINBASE_MATURITY, GAP};
use wallet::tagged_sha3;
use wallet::text::{atoms_from_text, coins_text, Address};

pub const USAGE: &str = "\
pqr-wallet-online: test wallet that uses a node on this computer. Pre-launch: no coin exists yet.

  balance <wallet>
      Says what the wallet holds.
  receive <wallet> [--scheme shake|sha2]
      Prints the first address that has never been used.
  send <wallet> <address> <amount> --out <file> [--fee <amount>] [--scheme shake|sha2] [--yes]
      Shows the payment, asks, signs it, writes it to the file and gives it to the node.
      --scheme is for the key of the change.
  submit <file>
      Gives a signed payment to the node again, or for the first time. If it is already in a
      block, says in which one.

Every command takes --port <n>, the node's port (19332 if absent). The first three take --gap <n>,
the number of unused addresses to search after the last used one (20 if absent, and never fewer).
Amounts are in PQR, such as 0.05. The other wallet commands, such as new and backup, are in
pqr-wallet.
";

const DEFAULT_PORT: u16 = 19332;

/// A transaction as large as a block, as text with a line end.
const MAX_TRANSACTION_TEXT: u64 = 2 * W_MAX + 2;

/// Runs one command. `args` does not contain the program's name.
pub fn run(args: &[String], input: &mut dyn BufRead, output: &mut dyn Write) -> Result<()> {
    let Some((command, rest)) = args.split_first() else {
        return Err(USAGE.into());
    };
    let mut args = Args::new(rest);
    let port = u16::try_from(args.number("--port", DEFAULT_PORT.into())?)
        .map_err(|_| "--port needs a number up to 65,535")?;
    let node = (Ipv4Addr::LOCALHOST, port).into();
    match command.as_str() {
        "balance" => balance(node, &mut args, output),
        "receive" => receive(node, &mut args, output),
        "send" => send(node, &mut args, input, output),
        "submit" => submit(node, &mut args, output),
        "help" | "--help" | "-h" => print(output, USAGE),
        _ => Err(format!("there is no command {command}\n\n{USAGE}")),
    }
}

/// The bytes of the block at `height`, or `None` above the tip.
fn block_at(node: SocketAddr, height: u64) -> std::result::Result<Option<Vec<u8>>, CallError> {
    #[derive(Deserialize)]
    struct BlockAt {
        block: Hex<Vec<u8>>,
    }
    let found: Option<BlockAt> = call(node, "getblock", json!({ "height": height }))?;
    Ok(found.map(|found| found.block.0))
}

#[derive(Deserialize)]
struct Pending {
    transactions: Vec<Hex<Vec<u8>>>,
}

/// Searches the chain and the payments that wait for the next block.
fn find(node: SocketAddr, gap: u32, wallet: &Wallet) -> Result<Found> {
    let pending: Pending = call(node, "getpending", json!({})).map_err(|e| e.to_string())?;
    let pending = pending.transactions.iter();
    let waiting: std::result::Result<Vec<_>, _> =
        pending.map(|tx| Transaction::decode(&tx.0)).collect();
    let waiting = waiting.map_err(|_| "a waiting transaction from the node is damaged")?;
    let digest = |path: &KeyPath| wallet.key(path).locking_digest();
    scan(
        &wallet.genesis_id,
        gap,
        digest,
        |height| block_at(node, height),
        &waiting,
    )
    .map_err(|e| e.to_string())
}

fn gap(args: &mut Args) -> Result<u32> {
    let gap = args.number("--gap", GAP)?;
    if gap < GAP {
        return Err(format!("--gap needs a number from {GAP}"));
    }
    Ok(gap)
}

fn balance(node: SocketAddr, args: &mut Args, output: &mut dyn Write) -> Result<()> {
    let gap = gap(args)?;
    let [path] = args.files(["the wallet file"])?;
    let found = find(node, gap, &read_wallet(&path)?)?;
    let next = found.height.saturating_add(1);
    let total = |wanted: &dyn Fn(&Coin) -> bool| {
        let coins = found.coins.iter().filter(|coin| wanted(coin));
        let amounts: Vec<_> = coins.map(|coin| coin.output.amount.get()).collect();
        let atoms = coins_text(amounts.iter().copied().fold(0, u64::saturating_add));
        format!("{atoms} in {} coin(s)", amounts.len())
    };
    let text = format!(
        "Height   {}\nReady    {}\nMined    {}, less than {COINBASE_MATURITY} blocks ago\n\
         Coming   {}, in the next block\n",
        found.height,
        total(&|coin| coin.spendable_at(next)),
        total(&|coin| coin.is_coinbase && !coin.spendable_at(next)),
        total(&|coin| coin.height == next),
    );
    print(output, &text)
}

fn receive(node: SocketAddr, args: &mut Args, output: &mut dyn Write) -> Result<()> {
    let (scheme, gap) = (args.scheme()?, gap(args)?);
    let [path] = args.files(["the wallet file"])?;
    let wallet = read_wallet(&path)?;
    let path = find(node, gap, &wallet)?
        .unused
        .next(scheme, Branch::Receive);
    print(output, &format!("{}\n", address_of(&wallet, &path)))
}

fn send(
    node: SocketAddr,
    args: &mut Args,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<()> {
    let out = args.required("--out")?;
    let yes = args.flag("--yes");
    let (scheme, gap) = (args.scheme()?, gap(args)?);
    let fee = args.option("--fee")?.unwrap_or("0".into());
    let [path, to, amount] = args.files(["the wallet file", "the address", "the amount"])?;
    let atoms = |text: &str| atoms_from_text(text).ok_or(format!("{text} is not an amount"));
    let (amount, fee) = (atoms(&amount)?, atoms(&fee)?);
    let wallet = read_wallet(&path)?;
    let to = Address::parse_for(wallet.network, &to).map_err(|e| format!("{to}: {e}"))?;

    let found = find(node, gap, &wallet)?;
    let request = pay(&wallet, &found, &to, amount, fee, scheme).map_err(|e| e.to_string())?;
    let reviewed = request.review(&wallet).map_err(|e| e.to_string())?;
    sign_reviewed(&wallet, reviewed, &out, yes, input, output)?;
    submit_file(node, &out, output)
}

fn submit(node: SocketAddr, args: &mut Args, output: &mut dyn Write) -> Result<()> {
    let [path] = args.files(["the transaction file"])?;
    submit_file(node, &path, output)
}

/// The height of the newest block that contains `payment`. The node refuses such a payment as it
/// refuses one whose coins are gone.
fn block_of(node: SocketAddr, payment: &BaseTx) -> std::result::Result<Option<u64>, CallError> {
    #[derive(Deserialize)]
    struct Info {
        height: u64,
    }
    let tip: Info = call(node, "getchaininfo", json!({}))?;
    for height in (0..=tip.height).rev() {
        let block = block_at(node, height)?.and_then(|block| Block::decode(&block).ok());
        if block.is_some_and(|block| block.txs.as_slice().iter().any(|tx| tx.base() == payment)) {
            return Ok(Some(height));
        }
    }
    Ok(None)
}

fn submit_file(node: SocketAddr, path: &str, output: &mut dyn Write) -> Result<()> {
    let text = read_file(path, MAX_TRANSACTION_TEXT)?;
    let bytes = from_hex(text.trim()).ok_or(format!("{path} is not hexadecimal text"))?;
    let payment = Transaction::decode(&bytes).map_err(|_| format!("{path} is not a payment"))?;
    let id = to_hex(&txid(&tagged_sha3, payment.base()));
    let sent = call(
        node,
        "sendtransaction",
        json!({ "transaction": Hex(bytes) }),
    );
    let error = match sent {
        Ok(IgnoredAny) => {
            return print(output, &format!("Waiting for the next block: {id}\n"));
        }
        Err(CallError::Refused { message, .. }) => match block_of(node, payment.base()) {
            Ok(Some(height)) => return print(output, &format!("Paid in block {height}: {id}\n")),
            Ok(None) => format!("The node refuses the payment, which is in no block: {message}"),
            Err(e) => e.to_string(),
        },
        Err(e) => e.to_string(),
    };
    Err(format!(
        "{error}\nThe signed payment is still in {path}. Submit that file again before you pay \
         anew, because a new payment could pay twice."
    ))
}
