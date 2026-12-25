//! The commands of `pqr-wallet-online`: a wallet that asks a node on this computer
//! (`docs/wallet-format.md` §7).
//!
//! It is a program of its own so that the signer `pqr-wallet` contains no network code. Both use
//! the same wallet file, and every payment goes through the same review and signer.
#![forbid(unsafe_code)]

use core_types::codec::{txid, BaseTx, Spend, Transaction, Wire};
use core_types::weight::W_MAX;
use core_types::Hash32;
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use node_rpc::jsonrpc::RpcError;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::net::{Ipv4Addr, SocketAddr};
use wallet::cli::{address_of, print, read_file, read_wallet, sign_reviewed, Args, Result};
use wallet::file::{from_hex, to_hex, Wallet};
use wallet::keys::{Branch, KeyPath};
use wallet::pay::{pay, Fee};
use wallet::scan::{fate, scan, Coin, Fate, Found, COINBASE_MATURITY, GAP};
use wallet::tagged_sha3;
use wallet::text::{atoms_from_text, coins_text, Address};

pub const USAGE: &str = "\
pqr-wallet-online: test wallet that uses a node on this computer. Pre-launch: no coin exists yet.

  balance <wallet>
      Says what the wallet holds.
  receive <wallet> [--scheme shake|sha2]
      Prints the first address that has never been used.
  send <wallet> <address> <amount> --out <file> [--instead-of <file>] [--fee <amount>]
       [--scheme shake|sha2] [--yes]
      Shows the payment, asks, signs it, writes it to the file and gives it to the node.
      --instead-of names an older payment that is in no block yet. The new one spends all of its
      coins, so that they cannot both go through. --scheme is for the key of the change. The fee
      is the least that nodes pass on, and with --instead-of also the older payment's fee, unless
      --fee names one.
  submit <file>
      Gives a signed payment to the node again, or for the first time. If it is already in a
      block, or another payment has taken its coins there, says in which one.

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

#[derive(Deserialize)]
struct Info {
    height: u64,
}

#[derive(Deserialize)]
struct BlockAt {
    block: Hex<Vec<u8>>,
}

/// The node's blocks: the bytes of the one at a height, or `None` above the tip.
fn blocks(node: SocketAddr) -> Result<impl FnMut(u64) -> Result<Option<Vec<u8>>>> {
    let tip: Info = call(node, "getchaininfo", json!({})).map_err(|e| e.to_string())?;
    Ok(move |height| {
        let found: Option<BlockAt> =
            call(node, "getblock", json!({ "height": height })).map_err(|e| e.to_string())?;
        if found.is_none() && height <= tip.height {
            return Err(format!(
                "the node does not give block {height}, so try again"
            ));
        }
        Ok(found.map(|found| found.block.0))
    })
}

#[derive(Deserialize)]
struct Pending {
    transactions: Vec<Hex<Vec<u8>>>,
    next: Option<u64>,
}

/// The transactions that wait for a block, parents before their children.
fn waiting(node: SocketAddr) -> Result<Vec<Transaction>> {
    let mut found = Vec::new();
    let mut after = None;
    loop {
        let page: Pending =
            call(node, "getpending", json!({ "after": after })).map_err(|e| e.to_string())?;
        let page_of = |tx: &Hex<Vec<u8>>| Transaction::decode(&tx.0);
        let txs: std::result::Result<Vec<_>, _> = page.transactions.iter().map(page_of).collect();
        found.extend(txs.map_err(|_| "a waiting transaction from the node is damaged")?);
        match page.next {
            None => return Ok(found),
            next if next > after => after = next,
            _ => return Err("the node repeats its waiting transactions".into()),
        }
    }
}

/// Takes out what a new payment instead of `old` replaces: all that spends a coin of `old`, such as
/// `old` itself, and what depends on that.
fn without(waiting: &mut Vec<Transaction>, old: &Spend) {
    let mut gone = HashSet::new();
    waiting.retain(|tx| {
        let BaseTx::Spend(spend) = tx.base() else {
            return true;
        };
        let replaced = spend.inputs.as_slice().iter().any(|input| {
            let old = old.inputs.as_slice().iter();
            let coin = input.prevout;
            gone.contains(&coin.txid) || old.map(|input| input.prevout).any(|old| old == coin)
        });
        if replaced {
            gone.insert(txid(&tagged_sha3, tx.base()));
        }
        !replaced
    });
}

/// Searches the chain and the payments that wait for a block, as they are without the ones that a
/// payment instead of `old` replaces.
fn find(node: SocketAddr, gap: u32, wallet: &Wallet, old: Option<&Spend>) -> Result<Found> {
    let mut waiting = waiting(node)?;
    if let Some(old) = old {
        without(&mut waiting, old);
    }
    let digest = |path: &KeyPath| wallet.key(path).locking_digest();
    scan(&wallet.genesis_id, gap, digest, blocks(node)?, &waiting).map_err(|e| e.to_string())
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
    let found = find(node, gap, &read_wallet(&path)?, None)?;
    let next = found.height.saturating_add(1);
    let total = |wanted: &dyn Fn(&Coin) -> bool| {
        let coins = found.coins.iter().filter(|coin| wanted(coin));
        let amounts: Vec<_> = coins.map(|coin| coin.output.amount.get()).collect();
        let atoms = coins_text(amounts.iter().copied().fold(0, u64::saturating_add));
        format!("{atoms} in {} coin(s)", amounts.len())
    };
    let text = format!(
        "Height   {}\nReady    {}\nMined    {}, less than {COINBASE_MATURITY} blocks ago\n\
         Coming   {}, in payments that wait for a block\n",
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
    let path = find(node, gap, &wallet, None)?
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
    let fee = args.option("--fee")?;
    let old = args.option("--instead-of")?;
    let [path, to, amount] = args.files(["the wallet file", "the address", "the amount"])?;
    let atoms = |text: &str| atoms_from_text(text).ok_or(format!("{text} is not an amount"));
    let amount = atoms(&amount)?;
    let fee = match fee {
        Some(fee) => Fee::Atoms(atoms(&fee)?),
        None => Fee::Lowest,
    };
    let old = old.map(|path| Payment::read(&path)).transpose()?;
    let wallet = read_wallet(&path)?;
    let to = Address::parse_for(wallet.network, &to).map_err(|e| format!("{to}: {e}"))?;

    let old = old.as_ref().map(|old| &old.spend);
    let found = find(node, gap, &wallet, old)?;
    let request = pay(&wallet, &found, &to, amount, fee, scheme, old).map_err(|e| e.to_string())?;
    let reviewed = request.review(&wallet).map_err(|e| e.to_string())?;
    sign_reviewed(&wallet, reviewed, &out, yes, input, output)?;
    submit_file(node, &out, output)
}

fn submit(node: SocketAddr, args: &mut Args, output: &mut dyn Write) -> Result<()> {
    let [path] = args.files(["the transaction file"])?;
    submit_file(node, &path, output)
}

/// A signed payment from a file.
struct Payment {
    bytes: Vec<u8>,
    txid: Hash32,
    spend: Spend,
}

impl Payment {
    fn read(path: &str) -> Result<Self> {
        let text = read_file(path, MAX_TRANSACTION_TEXT)?;
        let bytes = from_hex(text.trim()).ok_or(format!("{path} is not hexadecimal text"))?;
        let tx = Transaction::decode(&bytes).ok();
        let Some(BaseTx::Spend(spend)) = tx.as_ref().map(Transaction::base) else {
            return Err(format!("{path} is not a payment"));
        };
        Ok(Payment {
            txid: txid(&tagged_sha3, &BaseTx::Spend(spend.clone())),
            spend: spend.clone(),
            bytes,
        })
    }
}

fn submit_file(node: SocketAddr, path: &str, output: &mut dyn Write) -> Result<()> {
    #[derive(Deserialize)]
    struct Sent {
        txid: Hex<Hash32>,
    }
    let payment = Payment::read(path)?;
    let id = to_hex(&payment.txid);
    let transaction = json!({ "transaction": Hex(payment.bytes) });
    let sent: std::result::Result<Sent, _> = call(node, "sendtransaction", transaction);
    let error = match sent {
        Ok(sent) if sent.txid.0 == payment.txid => {
            return print(output, &format!("Waiting for a block: {id}\n"));
        }
        Ok(_) => "the node answered for another payment".into(),
        // It also refuses a payment that is in a block.
        Err(CallError::Refused { code, message }) if code == RpcError::TRANSACTION_REFUSED => {
            let fate = blocks(node)
                .and_then(|blocks| fate(&payment.spend, blocks).map_err(|e| e.to_string()));
            match fate {
                Ok(Fate::Paid { height }) => {
                    return print(output, &format!("Paid in block {height}: {id}\n"));
                }
                Ok(Fate::Replaced { height, by }) => {
                    return Err(format!(
                        "Not paid: {id}\nBlock {height} contains another payment that spent a coin \
                         of this one: {}\nIf both were meant to pay the same thing, for example \
                         because one was sent instead of the other, the other one has paid it, \
                         so do not pay anew. Otherwise you can pay anew when some more blocks have \
                         followed. This one cannot go through unless that block is replaced.",
                        to_hex(&by)
                    ));
                }
                Ok(Fate::Open) => {
                    format!("The node refuses the payment, which is in no block: {message}")
                }
                Err(e) => e,
            }
        }
        Err(e) => e.to_string(),
    };
    Err(format!(
        "{error}\nThe signed payment is still in {path} and can go through at any time. Submit that \
         file again. To pay anew, use send with --instead-of {path}, because otherwise both \
         payments could go through."
    ))
}
