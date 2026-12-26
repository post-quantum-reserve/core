//! The commands of `pqr-wallet`, and what `pqr-wallet-online` shares with them.

use crate::file::{from_hex, hash_from_hex, to_hex, Wallet};
use crate::keys::{Branch, KeyPath, Network, Seed};
use crate::request::{Outcome, Reviewed, SigningRequest};
use crate::text::{coins_text, seed_from_text, seed_to_text, Address};
use core_types::codec::{SchemeId, Transaction, Wire};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use zeroize::Zeroizing;

pub const USAGE: &str = "\
pqr-wallet: test wallet for the Continuon testnet. Pre-launch: no coin exists yet.

  new <wallet> --network testnet|regtest --genesis <id>
      Makes a wallet file with a new seed.
  restore <wallet> --genesis <id>
      Makes a wallet file from the recovery text on standard input.
  backup <wallet>
      Prints the recovery text. Whoever sees it can spend the coins.
  address <wallet> [--index <n>] [--count <n>] [--change] [--scheme shake|sha2]
      Prints addresses, by default the first one.
  show <wallet> <request>
      Says what a signing request would do.
  sign <wallet> <request> --out <file> [--yes]
      Shows the request, asks, and writes the signed transaction.

The wallet file is not encrypted. Requests and transactions are files of hexadecimal text.
";

/// Largest wallet or request that is read: a request with 1,024 inputs and outputs has 432 KB as
/// text.
const MAX_FILE_BYTES: u64 = 1 << 20;

pub type Result<T> = std::result::Result<T, String>;

/// Runs a program with its arguments and the terminal.
pub fn main_with(run: fn(&[String], &mut dyn BufRead, &mut dyn Write) -> Result<()>) -> ExitCode {
    let args: std::result::Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect();
    let mut output = std::io::stdout().lock();
    let done = args
        .map_err(|_| "an argument is not valid Unicode".to_owned())
        .and_then(|args| run(&args, &mut std::io::stdin().lock(), &mut output))
        .and_then(|()| flush(&mut output));
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

/// Runs one command. `args` does not contain the program's name.
pub fn run(args: &[String], input: &mut dyn BufRead, output: &mut dyn Write) -> Result<()> {
    let Some((command, rest)) = args.split_first() else {
        return Err(USAGE.into());
    };
    let mut args = Args::new(rest);
    match command.as_str() {
        "new" => new(&mut args, output),
        "restore" => restore(&mut args, input, output),
        "backup" => backup(&mut args, output),
        "address" => address(&mut args, output),
        "show" => show(&mut args, output),
        "sign" => sign(&mut args, input, output),
        "help" | "--help" | "-h" => print(output, USAGE),
        _ => Err(format!("there is no command {command}\n\n{USAGE}")),
    }
}

/// The arguments that no command has taken yet.
pub struct Args(Vec<String>);

impl Args {
    pub fn new(args: &[String]) -> Self {
        Args(args.to_vec())
    }

    /// Takes `--name` if it is there.
    pub fn flag(&mut self, name: &str) -> bool {
        let at = self.0.iter().position(|arg| arg == name);
        at.map(|at| self.0.remove(at)).is_some()
    }

    /// Takes `--name value` if it is there.
    pub fn option(&mut self, name: &str) -> Result<Option<String>> {
        let Some(at) = self.0.iter().position(|arg| arg == name) else {
            return Ok(None);
        };
        if at + 1 == self.0.len() {
            return Err(format!("{name} needs a value"));
        }
        self.0.remove(at);
        Ok(Some(self.0.remove(at)))
    }

    pub fn required(&mut self, name: &str) -> Result<String> {
        self.option(name)?.ok_or(format!("{name} is missing"))
    }

    pub fn number(&mut self, name: &str, default: u32) -> Result<u32> {
        match self.option(name)? {
            None => Ok(default),
            Some(text) => text
                .parse()
                .map_err(|_| format!("{name} needs a number below 4,294,967,296")),
        }
    }

    /// The scheme for new keys.
    pub fn scheme(&mut self) -> Result<SchemeId> {
        match self.option("--scheme")?.as_deref() {
            None | Some("shake") => Ok(SchemeId::Shake128s),
            Some("sha2") => Ok(SchemeId::Sha2_128s),
            Some(_) => Err("--scheme must be shake or sha2".into()),
        }
    }

    /// Takes the remaining arguments, which must be the file names called `names`.
    pub fn files<const N: usize>(&mut self, names: [&str; N]) -> Result<[String; N]> {
        if let Some(option) = self.0.iter().find(|arg| arg.starts_with("--")) {
            return Err(format!(
                "this command has no option {option}, or it is there twice"
            ));
        }
        std::mem::take(&mut self.0)
            .try_into()
            .map_err(|_| format!("this command needs exactly: {}", names.join(", ")))
    }
}

fn new(args: &mut Args, output: &mut dyn Write) -> Result<()> {
    let name = args.required("--network")?;
    let network = Network::ALL
        .into_iter()
        .find(|network| network.name() == name)
        .ok_or("--network must be testnet or regtest")?;
    let genesis_id = hash_from_hex(&args.required("--genesis")?)?;
    let seed = Seed::random().map_err(|e| format!("no random numbers from the system: {e}"))?;
    let wallet = Wallet {
        network,
        genesis_id,
        seed,
    };
    create_wallet(args, &wallet, output)?;
    print(
        output,
        "Write down its recovery text now: pqr-wallet backup <wallet>\n",
    )
}

fn restore(args: &mut Args, input: &mut dyn BufRead, output: &mut dyn Write) -> Result<()> {
    let genesis_id = hash_from_hex(&args.required("--genesis")?)?;
    // Longer than any recovery text. The capacity avoids copies of the seed in freed memory.
    let mut text = Zeroizing::new(String::with_capacity(1000));
    input
        .take(1000)
        .read_line(&mut text)
        .map_err(|e| format!("standard input: {e}"))?;
    let (network, seed) =
        seed_from_text(text.trim()).map_err(|e| format!("the recovery text: {e}"))?;
    let wallet = Wallet {
        network,
        genesis_id,
        seed,
    };
    create_wallet(args, &wallet, output)
}

fn create_wallet(args: &mut Args, wallet: &Wallet, output: &mut dyn Write) -> Result<()> {
    let [path] = args.files(["the wallet file"])?;
    let text = wallet.to_text().ok_or("the seed cannot be written")?;
    create_file(&path, text.as_bytes())?;
    let first = KeyPath {
        scheme: SchemeId::Shake128s,
        branch: Branch::Receive,
        index: 0,
    };
    let line = format!(
        "Made a {} wallet. Its first address:\n{}\n",
        wallet.network.name(),
        address_of(wallet, &first)
    );
    print(output, &line)
}

fn backup(args: &mut Args, output: &mut dyn Write) -> Result<()> {
    let [path] = args.files(["the wallet file"])?;
    let wallet = read_wallet(&path)?;
    let text = seed_to_text(wallet.network, &wallet.seed).ok_or("the seed cannot be written")?;
    print(output, &format!("{}\n", *text))
}

fn address(args: &mut Args, output: &mut dyn Write) -> Result<()> {
    let first = args.number("--index", 0)?;
    let count = args.number("--count", 1)?;
    let branch = if args.flag("--change") {
        Branch::Change
    } else {
        Branch::Receive
    };
    let scheme = args.scheme()?;
    let [path] = args.files(["the wallet file"])?;
    let wallet = read_wallet(&path)?;
    let end = first.checked_add(count).ok_or("there are no such keys")?;
    for index in first..end {
        let path = KeyPath {
            scheme,
            branch,
            index,
        };
        print(output, &format!("{}\n", address_of(&wallet, &path)))?;
    }
    Ok(())
}

fn show(args: &mut Args, output: &mut dyn Write) -> Result<()> {
    let [wallet, request] = args.files(["the wallet file", "the request file"])?;
    let wallet = read_wallet(&wallet)?;
    let reviewed = review(&wallet, &request)?;
    print(output, &describe(&wallet, &reviewed))
}

fn sign(args: &mut Args, input: &mut dyn BufRead, output: &mut dyn Write) -> Result<()> {
    let out = args.required("--out")?;
    let yes = args.flag("--yes");
    let [wallet, request] = args.files(["the wallet file", "the request file"])?;
    let wallet = read_wallet(&wallet)?;
    let reviewed = review(&wallet, &request)?;
    sign_reviewed(&wallet, reviewed, &out, yes, input, output)?;
    Ok(())
}

/// Shows the request, asks unless `yes`, signs it, and writes the transaction to a new file.
pub fn sign_reviewed(
    wallet: &Wallet,
    reviewed: Reviewed,
    out: &str,
    yes: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<Transaction> {
    print(output, &describe(wallet, &reviewed))?;
    if !yes {
        print(output, "Type yes to sign: ")?;
        flush(output)?;
        let mut answer = String::new();
        input
            .take(100)
            .read_line(&mut answer)
            .map_err(|e| format!("standard input: {e}"))?;
        if answer.trim() != "yes" {
            return Err("nothing was signed".into());
        }
    }
    let transaction = reviewed.sign().map_err(|e| e.to_string())?;
    let text = format!("{}\n", to_hex(&transaction.encode()));
    create_file(out, text.as_bytes())?;
    print(output, "Signed.\n")?;
    Ok(transaction)
}

fn review(wallet: &Wallet, path: &str) -> Result<Reviewed> {
    let text = read_file(path, MAX_FILE_BYTES)?;
    let bytes = from_hex(text.trim()).ok_or(format!("{path} is not hexadecimal text"))?;
    let request =
        SigningRequest::decode(&bytes).map_err(|e| format!("{path} is not a request: {e:?}"))?;
    request
        .review(wallet)
        .map_err(|e| format!("{path} is refused: {e}"))
}

fn describe(wallet: &Wallet, reviewed: &Reviewed) -> String {
    let mut text = format!(
        "Network  {}, genesis {}\n",
        wallet.network.name(),
        to_hex(&wallet.genesis_id)
    );
    for outcome in reviewed.outcomes() {
        text += &match outcome {
            Outcome::Pays { to, atoms } => format!("Pays     {} to {to}\n", coins_text(*atoms)),
            Outcome::Change { path, atoms } => format!(
                "Change   {} back to this wallet, {} change key {}\n",
                coins_text(*atoms),
                scheme_name(path.scheme),
                path.index
            ),
            Outcome::Burns { atoms, payload } => format!(
                "Burns    {} for ever, with the data {:?}\n",
                coins_text(*atoms),
                to_hex(payload)
            ),
        };
    }
    let spend = reviewed.spend();
    text += &format!(
        "Fee      {}\nSpends   {} from {} input(s)\n",
        coins_text(reviewed.fee_atoms()),
        coins_text(reviewed.total_input_atoms()),
        spend.inputs.as_slice().len()
    );
    if spend.min_spend_height > 0 {
        text += &format!("Valid    from height {}\n", spend.min_spend_height);
    }
    let ages = spend.inputs.as_slice().iter();
    let age = ages.map(|input| input.min_input_age_blocks).max();
    if let Some(age @ 1..) = age {
        text += &format!("Valid    once every input has its required age, at most {age} blocks\n");
    }
    // The last line, because a request with many outputs can push the others off the screen.
    let pays = |outcome: &&Outcome| matches!(outcome, Outcome::Pays { .. });
    text += &format!(
        "Leaves   {} in total, with {} payment(s)\n",
        coins_text(reviewed.leaving_atoms()),
        reviewed.outcomes().iter().filter(pays).count()
    );
    text
}

fn scheme_name(scheme: SchemeId) -> &'static str {
    match scheme {
        SchemeId::Sha2_128s => "sha2",
        SchemeId::Shake128s => "shake",
    }
}

pub fn address_of(wallet: &Wallet, path: &KeyPath) -> Address {
    Address {
        network: wallet.network,
        locking_digest: wallet.key(path).locking_digest(),
    }
}

pub fn read_wallet(path: &str) -> Result<Wallet> {
    Wallet::from_text(&read_file(path, MAX_FILE_BYTES)?).map_err(|e| format!("{path}: {e}"))
}

/// Reads a file of at most `limit` bytes.
pub fn read_file(path: &str, limit: u64) -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    let read = File::open(path).and_then(|file| file.take(limit + 1).read_to_string(&mut text));
    match read {
        Err(e) => Err(format!("{path}: {e}")),
        Ok(n) if n as u64 > limit => Err(format!("{path} is too large")),
        Ok(_) => Ok(text),
    }
}

/// Makes a file that only its owner can read. It never replaces one, because that could destroy
/// a seed.
fn create_file(path: &str, content: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|e| format!("{path}: {e}"))?;
    let written = file.write_all(content).and_then(|()| file.sync_all());
    written.map_err(|e| format!("{path}: {e}"))?;
    // Without this a power failure can lose the new file's name.
    #[cfg(unix)]
    if let Some(dir) = Path::new(path).parent() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        let synced = File::open(dir).and_then(|dir| dir.sync_all());
        synced.map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

pub fn print(output: &mut dyn Write, text: &str) -> Result<()> {
    output
        .write_all(text.as_bytes())
        .map_err(|e| format!("output: {e}"))
}

fn flush(output: &mut dyn Write) -> Result<()> {
    output.flush().map_err(|e| format!("output: {e}"))
}
