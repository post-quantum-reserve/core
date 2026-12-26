//! The file of waiting transactions by itself. What a node does with it is in
//! `crates/devnet/tests/mempool.rs`.

use node::saved::{Saved, MAGIC, SPARE};
use std::path::PathBuf;

/// The bytes of a record besides its transaction.
const HEAD: u64 = 16;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pqr-saved-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join("waiting")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// It may hold 16 MiB and a quarter of what waits besides what waits. The length counts from the
/// records that were there, that came, or that the new file got.
#[test]
fn when_the_file_is_wasteful() {
    let dir = Dir::new("wasteful");
    let (mut saved, txs) = Saved::open(dir.file()).unwrap();
    assert!(txs.is_empty());
    // These are no transactions. Only their length matters here.
    let part = vec![7; 1 << 20];
    let limit = 16 << 20;
    assert_eq!(SPARE, limit);
    let start = MAGIC.len() as u64;
    for _ in 0..15 {
        saved.add(&part, 0).unwrap();
    }
    let rest = limit - start - 15 * (HEAD + part.len() as u64) - HEAD;
    saved.add(&vec![7; rest as usize], 0).unwrap();
    assert_eq!(std::fs::metadata(dir.file()).unwrap().len(), limit);
    assert!(!saved.is_wasteful(0));
    saved.add(&[7; 984], 0).unwrap();
    // 1,000 bytes too many are fine once 800 wait.
    assert!(saved.is_wasteful(0));
    assert!(saved.is_wasteful(799));
    assert!(!saved.is_wasteful(800));

    // The same once it is written anew.
    saved.replace([(&part[..], 0)].into_iter()).unwrap();
    let length = start + HEAD + part.len() as u64;
    assert_eq!(std::fs::metadata(dir.file()).unwrap().len(), length);
    for _ in 0..14 {
        saved.add(&part, 0).unwrap();
    }
    let rest = limit - start - 15 * (HEAD + part.len() as u64) - HEAD;
    saved.add(&vec![7; rest as usize], 0).unwrap();
    assert!(!saved.is_wasteful(0));
    saved.add(&[], 0).unwrap();
    assert!(saved.is_wasteful(0));
}

/// A node that cannot read its file must not take it for an empty one, and write over it.
#[test]
fn a_directory_is_no_file() {
    let dir = Dir::new("directory");
    std::fs::create_dir(dir.file()).unwrap();
    assert!(Saved::open(dir.file()).is_err());
}

/// A wrong length must not make the node take that much memory.
#[test]
fn a_length_over_the_limit_ends_the_file() {
    let dir = Dir::new("length");
    let mut bytes = MAGIC.to_vec();
    bytes.extend(u32::MAX.to_le_bytes());
    bytes.extend([0; 100]);
    std::fs::write(dir.file(), bytes).unwrap();
    let (_, txs) = Saved::open(dir.file()).unwrap();
    assert!(txs.is_empty());
    assert_eq!(std::fs::read(dir.file()).unwrap(), MAGIC);
}
