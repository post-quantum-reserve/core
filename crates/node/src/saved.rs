//! The file that keeps waiting transactions over a restart (`docs/mempool.md` §6).
//!
//! Each accepted transaction is added at the end at once, so nothing has to happen when the node
//! stops, and a crash loses nothing that the operating system has got. What has left the mempool
//! stays in the file until there is too much of it, and then the file is written anew.
//!
//! The file starts with [`MAGIC`]. A record is `length: u32 ‖ since: u64 ‖ checksum: u32 ‖
//! transaction`, with little-endian numbers and the CRC-32C of all the rest. The first record that
//! is damaged or cut off ends the file. That can only lose waiting transactions, and never blocks.

use crate::crc32c::crc32c;
use core_types::codec::{Transaction, Wire};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const MAGIC: [u8; 8] = *b"PQRWAIT1";
const HEAD: usize = 16;
/// Longest transaction in the file. No block has room for a longer one.
const MAX_BYTES: usize = 2 << 20;
/// How much of the file may be of no use, besides a quarter of what is.
pub const SPARE: u64 = 16 << 20;

/// The file, open for writing.
#[derive(Debug)]
pub struct Saved {
    path: PathBuf,
    file: File,
    length: u64,
}

fn head(bytes: &[u8], since: u64) -> [u8; HEAD] {
    let mut head = [0; HEAD];
    let (numbers, checksum) = head.split_at_mut(12);
    let (length, time) = numbers.split_at_mut(4);
    length.copy_from_slice(&(bytes.len() as u32).to_le_bytes());
    time.copy_from_slice(&since.to_le_bytes());
    checksum.copy_from_slice(&crc32c(&[numbers, bytes]).to_le_bytes());
    head
}

/// Fills `part`. `false` if the file ends before.
fn fill(file: &mut impl Read, part: &mut [u8]) -> io::Result<bool> {
    match file.read_exact(part) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

/// The next transaction and when it came. `None` at the end, or where the file is damaged.
fn record(file: &mut impl Read) -> io::Result<Option<(Transaction, u64, u64)>> {
    let mut found = [0; HEAD];
    if !fill(file, &mut found)? {
        return Ok(None);
    }
    let [a, b, c, d, time @ .., _, _, _, _] = found;
    let length = u32::from_le_bytes([a, b, c, d]) as usize;
    if length > MAX_BYTES {
        return Ok(None);
    }
    let since = u64::from_le_bytes(time);
    let mut bytes = vec![0; length];
    if !fill(file, &mut bytes)? || head(&bytes, since) != found {
        return Ok(None);
    }
    let tx = Transaction::decode(&bytes).ok();
    Ok(tx.map(|tx| (tx, since, (HEAD + length) as u64)))
}

impl Saved {
    /// Opens the file, or creates it. Returns the transactions in it with the times at which they
    /// came, parents first. Some may have left the mempool since.
    pub fn open(path: impl Into<PathBuf>) -> io::Result<(Saved, Vec<(Transaction, u64)>)> {
        let path = path.into();
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        let mut txs = Vec::new();
        let mut length = MAGIC.len() as u64;
        let mut reader = BufReader::new(&mut file);
        let mut magic = [0; MAGIC.len()];
        let is_ours = fill(&mut reader, &mut magic)? && magic == MAGIC;
        if is_ours {
            while let Some((tx, since, size)) = record(&mut reader)? {
                txs.push((tx, since));
                length += size;
            }
        }
        drop(reader);
        if !is_ours {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&MAGIC)?;
        }
        // The next record goes where the last good one ends.
        file.set_len(length)?;
        file.seek(SeekFrom::Start(length))?;
        let saved = Saved { path, file, length };
        Ok((saved, txs))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Adds a transaction that came at `since`. After an error the file lacks it.
    pub fn add(&mut self, bytes: &[u8], since: u64) -> io::Result<()> {
        // In one write, so that a crash of this program cannot leave half a record.
        let record = [&head(bytes, since)[..], bytes].concat();
        if let Err(e) = self.file.write_all(&record) {
            // Nothing behind half a record would be read.
            self.file.set_len(self.length)?;
            self.file.seek(SeekFrom::Start(self.length))?;
            return Err(e);
        }
        self.length += record.len() as u64;
        Ok(())
    }

    /// Whether the file is much longer than what waits, which has this many bytes.
    pub fn is_wasteful(&self, waiting: u64) -> bool {
        self.length > waiting + waiting / 4 + SPARE
    }

    /// Writes the file anew, with these transactions only. A crash or an error leaves the
    /// old or the new one.
    pub fn replace<'a>(&mut self, txs: impl Iterator<Item = (&'a [u8], u64)>) -> io::Result<()> {
        let mut name = self.path.clone().into_os_string();
        name.push(".new");
        let new = PathBuf::from(name);
        let written = write_new(&new, txs);
        let written = written.and_then(|written| fs::rename(&new, &self.path).map(|()| written));
        if written.is_err() {
            // It may have filled the disk.
            let _ = fs::remove_file(&new);
        }
        (self.file, self.length) = written?;
        Ok(())
    }
}

/// Writes a file with these transactions. Returns it with its length.
fn write_new<'a>(
    path: &Path,
    txs: impl Iterator<Item = (&'a [u8], u64)>,
) -> io::Result<(File, u64)> {
    let mut file = BufWriter::new(File::create(path)?);
    file.write_all(&MAGIC)?;
    let mut length = MAGIC.len() as u64;
    for (bytes, since) in txs {
        file.write_all(&head(bytes, since))?;
        file.write_all(bytes)?;
        length += (HEAD + bytes.len()) as u64;
    }
    let file = file.into_inner().map_err(io::IntoInnerError::into_error)?;
    file.sync_all()?;
    Ok((file, length))
}
