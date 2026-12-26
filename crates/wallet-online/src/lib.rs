//! The commands of `pqr-wallet-online`: a wallet that asks a node on this computer
//! (`docs/wallet-format.md` §7).
//!
//! It is a program of its own so that the signer `pqr-wallet` contains no network code. Both use
//! the same wallet file, and every payment goes through the same review and signer.
#![forbid(unsafe_code)]

mod saved;

use core_types::codec::{single_sig_locking_digest, txid, BaseTx, Spend, Transaction, Wire};
use core_types::weight::W_MAX;
use core_types::Hash32;
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use node_rpc::jsonrpc::RpcError;
use saved::SavedScan;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::net::{Ipv4Addr, SocketAddr};
use wallet::cli::{address_of, print, read_file, read_wallet, sign_reviewed, Args, Result};
use wallet::file::{from_hex, to_hex, Wallet};
use wallet::keys::{Branch, KeyPath};
use wallet::pay::{pay, Fee, MIN_RATE};
use wallet::scan::{fate, resume, Coin, Fate, Found, COINBASE_MATURITY, GAP};
use wallet::tagged_sha3;
use wallet::text::{atoms_from_text, coins_text, Address};

pub const USAGE: &str = "\
pqr-wallet-online: test wallet that uses a node on this computer. Pre-launch: no coin exists yet.

  balance <wallet>
      Says what the wallet holds.
  receive <wallet> [--scheme shake|sha2]
      Prints the first address that has never been used.
  send <wallet> <address> <amount> --out <file> [--instead-of <file>]
       [--fee <amount> | --within <blocks>] [--scheme shake|sha2] [--yes]
      Shows the payment, asks, signs it, writes it to the file and gives it to the node.
      --instead-of names an older payment that is in no block yet. The new one spends all of its
      coins, so that they cannot both go through. --scheme is for the key of the change. The fee
      is the least that gets the payment into one of the next 3 blocks, or as many as --within
      says, if nothing better comes. With --instead-of it is at least the older payment's fee and
      the lowest one, and no less for its weight than the older one. --fee names another.
  submit <file>
      Gives a signed payment to the node again, or for the first time. If it is already in a
      block, or another payment has taken its coins there, says in which one.

Every command takes --port <n>, the node's port (19332 if absent). The first three take --gap <n>,
the number of unused addresses to search after the last used one (20 if absent, and never fewer).
The first three also keep what they have read of the chain in <wallet>.scan, so that the next one is
fast. It holds no secret key, but shows the wallet's coins. Without it they read the chain again.
Amounts are in PQR, such as 0.05. The other wallet commands, such as new and backup, are in
pqr-wallet.
";

const DEFAULT_PORT: u16 = 19332;

/// Blocks within which a payment should be mined.
const BLOCKS: u32 = 3;

/// The highest rate that is taken from the node without asking. A faulty or lying node must not
/// make the wallet pay whatever it likes, above all with `--yes`.
const MAX_RATE: u64 = 100 * MIN_RATE;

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
    tip: Hex<Hash32>,
    transactions: Vec<Hex<Vec<u8>>>,
    next: Option<u64>,
}

/// Times that the chain may change while the waiting transactions are read.
const MAX_CHANGES: u32 = 10;

/// The transactions that wait for a block, parents before their children.
fn waiting(node: SocketAddr) -> Result<Vec<Transaction>> {
    let mut found = Vec::new();
    let mut after = None;
    let mut tip = None;
    let mut changes = 0;
    while changes < MAX_CHANGES {
        let page: Pending =
            call(node, "getpending", json!({ "after": after })).map_err(|e| e.to_string())?;
        if *tip.get_or_insert(page.tip.0) != page.tip.0 {
            (found, after, tip) = (Vec::new(), None, None);
            changes += 1;
            continue;
        }
        let page_of = |tx: &Hex<Vec<u8>>| Transaction::decode(&tx.0);
        let txs: std::result::Result<Vec<_>, _> = page.transactions.iter().map(page_of).collect();
        found.extend(txs.map_err(|_| "a waiting transaction from the node is damaged")?);
        match page.next {
            None => return Ok(found),
            next if next > after => after = next,
            _ => return Err("the node repeats its waiting transactions".into()),
        }
    }
    Err("the chain kept changing, so try again".into())
}

fn share_a_coin(a: &Spend, b: &Spend) -> bool {
    let coins = |spend: &Spend| {
        let inputs = spend.inputs.as_slice().iter();
        inputs.map(|input| input.prevout).collect::<HashSet<_>>()
    };
    !coins(a).is_disjoint(&coins(b))
}

/// The waiting payments that the node could drop for `new`, because they spend a coin of it. Only
/// their sender can do that, so they are payments of the same wallet. `old` is left out, because
/// `new` is meant to replace it.
fn rivals(waiting: &[Transaction], new: &Spend, old: Option<&Spend>) -> Vec<String> {
    let rival = |tx: &&Transaction| match tx.base() {
        BaseTx::Spend(spend) => spend != new && Some(spend) != old && share_a_coin(spend, new),
        _ => false,
    };
    ids(waiting.iter().filter(rival))
}

fn ids<'a>(txs: impl Iterator<Item = &'a Transaction>) -> Vec<String> {
    txs.map(|tx| to_hex(&txid(&tagged_sha3, tx.base())))
        .collect()
}

/// Takes out what a new payment instead of `old` replaces: all that spends a coin of `old`, such as
/// `old` itself, and what depends on that. Returns these transactions, but not `old`.
fn take_replaced(waiting: &mut Vec<Transaction>, old: &Spend) -> Vec<Transaction> {
    let mut gone = HashSet::new();
    let mut others = Vec::new();
    waiting.retain(|tx| {
        let BaseTx::Spend(spend) = tx.base() else {
            return true;
        };
        let mut inputs = spend.inputs.as_slice().iter();
        let depends = inputs.any(|input| gone.contains(&input.prevout.txid));
        let replaced = depends || share_a_coin(spend, old);
        if replaced {
            gone.insert(txid(&tagged_sha3, tx.base()));
            if spend != old {
                others.push(tx.clone());
            }
        }
        !replaced
    });
    others
}

/// The payments among `txs` that spend a coin with one of these locking digests.
fn paid_by(txs: &[Transaction], digests: &HashSet<Hash32>) -> Vec<String> {
    let spends = |tx: &&Transaction| {
        let mut witnesses = tx.witness().as_slice().iter();
        witnesses.any(|witness| {
            let digest = single_sig_locking_digest(&tagged_sha3, witness.scheme, &witness.pubkey);
            digests.contains(&digest)
        })
    };
    ids(txs.iter().filter(spends))
}

/// Searches the chain and the payments that wait for a block, as they are without the ones that a
/// payment instead of `old` replaces. Goes on from the scan that was saved next to the wallet file
/// at `path`, and saves this one. Refuses if another payment of this wallet is among the replaced
/// ones, because its payee would lose it without a word.
fn find(
    node: SocketAddr,
    gap: u32,
    path: &str,
    wallet: &Wallet,
    old: Option<&Spend>,
) -> Result<Found> {
    let mut waiting = waiting(node)?;
    let replaced = old.map(|old| take_replaced(&mut waiting, old));
    let digest = |path: &KeyPath| wallet.key(path).locking_digest();
    let file = SavedScan::of(path);
    let saved = file.read(wallet);
    let (found, history) = resume(
        &wallet.genesis_id,
        gap,
        saved.clone(),
        digest,
        blocks(node)?,
        &waiting,
    )
    .map_err(|e| e.to_string())?;
    if saved.as_ref() != Some(&history) {
        if let Err(e) = file.write(wallet, &history) {
            // The result is right without it, and a program may read the output.
            eprintln!("The next command will be slow, because this scan was not saved: {e}");
        }
    }
    let digests = history.digests().copied().collect();
    let ours = paid_by(&replaced.unwrap_or_default(), &digests);
    if !ours.is_empty() {
        return Err(format!(
            "This would also cancel another payment of this wallet that waits for a block: {}\n\
             If you sent that one instead of the old one, use --instead-of with its file. \
             Otherwise wait until it is in a block and more have followed. Then submit the old \
             payment again, which says whether you can pay anew.",
            ours.join(", ")
        ));
    }
    Ok(found)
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
    let found = find(node, gap, &path, &read_wallet(&path)?, None)?;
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
    let path = find(node, gap, &path, &wallet, None)?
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
    let within = args.number("--within", BLOCKS)?;
    let old = args.option("--instead-of")?;
    let [path, to, amount] = args.files(["the wallet file", "the address", "the amount"])?;
    let atoms = |text: &str| atoms_from_text(text).ok_or(format!("{text} is not an amount"));
    let amount = atoms(&amount)?;
    let fee = fee.map(|fee| atoms(&fee)).transpose()?;
    let old = old.map(|path| Payment::read(&path)).transpose()?;
    let wallet = read_wallet(&path)?;
    let to = Address::parse_for(wallet.network, &to).map_err(|e| format!("{to}: {e}"))?;

    let old = old.as_ref().map(|old| &old.spend);
    let found = find(node, gap, &path, &wallet, old)?;
    let fee = match fee {
        Some(fee) => Fee::Atoms(fee),
        None => Fee::Rate(fee_rate(node, within)?),
    };
    let request = pay(&wallet, &found, &to, amount, fee, scheme, old).map_err(|e| e.to_string())?;
    let reviewed = request.review(&wallet).map_err(|e| e.to_string())?;
    sign_reviewed(&wallet, reviewed, &out, yes, input, output)?;
    submit_file(node, &out, old, output)
}

/// The rate at which a payment is mined within so many blocks, if nothing better comes.
fn fee_rate(node: SocketAddr, blocks: u32) -> Result<u64> {
    #[derive(Deserialize)]
    struct Answer {
        rate: u64,
    }
    let blocks = json!({ "blocks": blocks });
    let answer: Answer = call(node, "getfeerate", blocks).map_err(|e| e.to_string())?;
    if answer.rate > MAX_RATE {
        return Err(format!(
            "The node asks for more than {} times the lowest fee. If you want to pay that, name \
             the fee with --fee.",
            MAX_RATE / MIN_RATE
        ));
    }
    Ok(answer.rate)
}

fn submit(node: SocketAddr, args: &mut Args, output: &mut dyn Write) -> Result<()> {
    let [path] = args.files(["the transaction file"])?;
    submit_file(node, &path, None, output)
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

/// Gives the payment in the file to the node. Every payment goes through here, so that none cancels
/// another one that waits, except `old`, without a word.
fn submit_file(
    node: SocketAddr,
    path: &str,
    old: Option<&Spend>,
    output: &mut dyn Write,
) -> Result<()> {
    #[derive(Deserialize)]
    struct Sent {
        txid: Hex<Hash32>,
    }
    let payment = Payment::read(path)?;
    let id = to_hex(&payment.txid);
    let still = format!("The signed payment is still in {path} and can go through at any time.");
    let again = format!(
        "{still} Submit that file again. To pay anew, use send with --instead-of {path}, because \
         otherwise both payments could go through."
    );
    let waiting = waiting(node).map_err(|e| format!("{e}\n{again}"))?;
    let rivals = rivals(&waiting, &payment.spend, old);
    if !rivals.is_empty() {
        return Err(format!(
            "Not submitted: {id}\n\
             It would cancel another payment that waits for a block and spends the same coin: {}\n\
             If you sent that one instead of this one, there is nothing to do. If this one was meant \
             to replace that one, use send with --instead-of and the file of that one. Otherwise \
             wait until it is in a block and more have followed. Then submit this one again, which \
             says whether you can pay anew.\n{still}",
            rivals.join(", ")
        ));
    }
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
    Err(format!("{error}\n{again}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::codec::{
        Amount, BoundedVec, InputWitness, OutPoint, SchemeId, Spendable, TxIn, TxOut,
        SIGNATURE_BYTES,
    };
    use node_rpc::jsonrpc::{result, Params, Service};
    use node_rpc::server::Server;
    use serde_json::value::RawValue;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::Arc;

    const OURS: [u8; 32] = [1; 32];
    const THEIRS: [u8; 32] = [2; 32];

    fn digest(pubkey: &[u8; 32]) -> Hash32 {
        single_sig_locking_digest(&tagged_sha3, SchemeId::Shake128s, pubkey)
    }

    /// Spends one coin with this key, and pays two outputs.
    fn payment(prevout: OutPoint, pubkey: [u8; 32], atoms: u64) -> Transaction {
        let output = TxOut::Spendable(Spendable {
            amount: Amount::new(atoms).unwrap(),
            locking_digest: [3; 32],
        });
        let input = TxIn {
            prevout,
            min_input_age_blocks: 0,
        };
        let spend = Spend {
            min_spend_height: 0,
            inputs: BoundedVec::new(vec![input]).unwrap(),
            outputs: BoundedVec::new(vec![output.clone(), output]).unwrap(),
        };
        let witness = InputWitness {
            scheme: SchemeId::Shake128s,
            pubkey,
            signature: Box::new([0; SIGNATURE_BYTES]),
        };
        Transaction::new(
            BaseTx::Spend(spend),
            BoundedVec::new(vec![witness]).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn a_replacement_cancels_no_other_payment_of_ours() {
        let coin = |n| OutPoint {
            txid: [n; 32],
            vout: 0,
        };
        let id = |tx: &Transaction| txid(&tagged_sha3, tx.base());
        let output = |tx: &Transaction, vout| OutPoint { txid: id(tx), vout };
        let old = payment(coin(7), OURS, 9);
        let BaseTx::Spend(old_spend) = old.base() else {
            panic!()
        };
        let received = payment(output(&old, 0), THEIRS, 8);
        let after = payment(output(&received, 0), THEIRS, 7);
        let change = payment(output(&old, 1), OURS, 6);
        let same_coin = payment(coin(7), OURS, 5);
        let other = payment(coin(8), OURS, 4);
        let digests = HashSet::from([digest(&OURS)]);
        for (waits, ours) in [
            // What the payee does with the old payment does not count.
            (vec![&old, &received, &after], vec![]),
            (vec![&old, &received, &change], vec![&change]),
            (vec![&same_coin], vec![&same_coin]),
        ] {
            let mut waiting: Vec<_> = waits.into_iter().cloned().collect();
            waiting.push(other.clone());
            let replaced = take_replaced(&mut waiting, old_spend);
            assert_eq!(waiting, std::slice::from_ref(&other));
            let ours: Vec<_> = ours.into_iter().map(|tx| to_hex(&id(tx))).collect();
            assert_eq!(paid_by(&replaced, &digests), ours);
        }

        // Submitting a payment that waits is fine, whatever depends on it.
        let BaseTx::Spend(new) = same_coin.base() else {
            panic!()
        };
        let waiting = [old.clone(), change, other];
        assert_eq!(rivals(&waiting, old_spend, None), [""; 0]);
        assert_eq!(rivals(&waiting, new, Some(old_spend)), [""; 0]);
        assert_eq!(rivals(&waiting, new, None), [to_hex(&id(&old))]);
    }

    /// Three answers: a page before a new block, a page after it, and the first page again.
    struct Moves(AtomicU8, [String; 2]);

    impl Service for Moves {
        fn call(&self, _: &str, _: Params<'_>) -> std::result::Result<Box<RawValue>, RpcError> {
            let [before, after] = &self.1;
            result(&match self.0.fetch_add(1, Ordering::Relaxed) {
                0 => json!({ "tip": to_hex(&[1; 32]), "transactions": [before], "next": 5 }),
                1 => json!({ "tip": to_hex(&[2; 32]), "transactions": [before], "next": null }),
                _ => json!({ "tip": to_hex(&[2; 32]), "transactions": [after], "next": null }),
            })
        }
    }

    #[test]
    fn a_new_tip_starts_the_list_again() {
        let coin = |n| OutPoint {
            txid: [n; 32],
            vout: 0,
        };
        let [before, after] = [1, 2].map(|n| payment(coin(n), OURS, 5));
        let texts = [&before, &after].map(|tx| to_hex(&tx.encode()));
        let server = Server::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let node = server.address().unwrap();
        let service = Arc::new(Moves(AtomicU8::new(0), texts));
        std::thread::spawn(move || server.serve(service));
        assert_eq!(waiting(node).unwrap(), [after]);
    }

    #[test]
    fn any_shared_coin_counts() {
        let coin = |n, vout| OutPoint {
            txid: [n; 32],
            vout,
        };
        let spend = |coins: &[OutPoint]| {
            let input = |prevout: &OutPoint| TxIn {
                prevout: *prevout,
                min_input_age_blocks: 0,
            };
            let BaseTx::Spend(mut spend) = payment(coins[0], OURS, 5).base().clone() else {
                panic!()
            };
            spend.inputs = BoundedVec::new(coins.iter().map(input).collect()).unwrap();
            spend
        };
        let two = spend(&[coin(1, 0), coin(2, 0)]);
        assert!(share_a_coin(&two, &spend(&[coin(3, 0), coin(2, 0)])));
        // Another output of the same transaction is another coin.
        assert!(!share_a_coin(&two, &spend(&[coin(2, 1)])));
    }
}
