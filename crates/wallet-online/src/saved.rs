//! The file next to the wallet file that keeps what the last scan has read
//! (`docs/wallet-format.md` §8). Losing it costs only time.

use std::fs::{remove_file, rename, File, OpenOptions};
use std::io::{ErrorKind, Read, Result, Write};
use wallet::file::Wallet;
use wallet::history::{History, FILE_START};

/// The saved scan of the wallet in the file `wallet`.
pub struct SavedScan {
    path: String,
    /// The next version, until it is complete.
    new: String,
}

impl SavedScan {
    pub fn of(wallet: &str) -> Self {
        SavedScan {
            path: format!("{wallet}.scan"),
            new: format!("{wallet}.scan.new"),
        }
    }

    /// `None` if there is no file, or not a sound one of this wallet.
    pub fn read(&self, wallet: &Wallet) -> Option<History> {
        History::from_bytes(wallet, &std::fs::read(&self.path).ok()?)
    }

    /// Replaces the file. If the program or the computer stops meanwhile, the old one is still
    /// there, or [`Self::read`] refuses the new one.
    pub fn write(&self, wallet: &Wallet, history: &History) -> std::result::Result<(), String> {
        for path in [&self.path, &self.new] {
            if !replaceable(path).map_err(|e| format!("{path}: {e}"))? {
                return Err(format!(
                    "{path} is something else, so it stays as it is. If you do not need it, \
                     delete it"
                ));
            }
        }
        self.replace(&history.to_bytes(wallet))
            .map_err(|e| format!("{}: {e}", self.path))
    }

    fn replace(&self, content: &[u8]) -> Result<()> {
        match remove_file(&self.new) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        // It shows the wallet's addresses and coins.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&self.new)?;
        file.write_all(content)?;
        file.sync_all()?;
        rename(&self.new, &self.path)
    }
}

/// Whether nothing is lost with this file: there is none, or it is a saved scan, or the beginning
/// of one. Another wallet's file can have the same name.
fn replaceable(path: &str) -> Result<bool> {
    let mut start = Vec::new();
    match File::open(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(true),
        file => file?
            .take(FILE_START.len() as u64)
            .read_to_end(&mut start)?,
    };
    Ok(FILE_START.starts_with(&start))
}
