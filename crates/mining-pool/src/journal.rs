//! The file with the log: one JSON object per line. Lines are only ever added.

use crate::ledger::{Entry, Ledger};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub struct Journal {
    file: File,
    length: u64,
}

fn damaged(line: usize, reason: impl std::fmt::Display) -> io::Error {
    let message = format!("line {line} of the log: {reason}");
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Reads one line of a log.
pub fn parse(line: &str) -> Result<Entry, serde_json::Error> {
    serde_json::from_str(line)
}

impl Journal {
    /// Opens or creates the file and applies what it holds to `ledger`. The lock lasts until the
    /// journal is dropped, so that no second pool writes into the same file.
    ///
    /// A last line without its end was being written when the computer stopped. It is cut off.
    pub fn open(path: &Path, ledger: &mut Ledger) -> io::Result<Journal> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        file.try_lock()
            .map_err(|_| io::Error::other("another pool uses this directory"))?;
        let mut length = 0;
        let mut reader = BufReader::new(&file);
        let mut line = String::new();
        for number in 1.. {
            line.clear();
            let bytes = reader.read_line(&mut line)?;
            if !line.ends_with('\n') {
                break;
            }
            let entry = parse(&line).map_err(|e| damaged(number, e))?;
            ledger.apply(&entry).map_err(|e| damaged(number, e))?;
            length += bytes as u64;
        }
        file.set_len(length)?;
        Ok(Journal { file, length })
    }

    /// Bytes in the file.
    pub fn length(&self) -> u64 {
        self.length
    }

    /// Adds one entry. It survives the end of the program, but the loss of power only after
    /// [`Journal::sync`].
    pub fn append(&mut self, entry: &Entry) -> io::Result<()> {
        let mut line = serde_json::to_vec(entry)?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.length += line.len() as u64;
        Ok(())
    }

    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    /// Whole lines from byte `from` on, about `most` bytes at most.
    pub fn read(&self, from: u64, most: u64) -> io::Result<String> {
        let mut file = &self.file;
        file.seek(SeekFrom::Start(from))?;
        let mut data = Vec::new();
        file.take(most.min(self.length.saturating_sub(from)))
            .read_to_end(&mut data)?;
        let whole = data
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |at| at + 1);
        data.truncate(whole);
        String::from_utf8(data).map_err(|e| damaged(0, e))
    }
}
