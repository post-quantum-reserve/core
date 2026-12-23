//! The few file operations the archive needs, behind a trait so that tests can cut the power
//! between any two of them.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// One flat directory of files.
///
/// A write or `set_len` is durable only after [`sync_file`](ArchiveFs::sync_file), and a new
/// file's name only after [`sync_dir`](ArchiveFs::sync_dir).
pub trait ArchiveFs {
    /// Names of all files, in any order.
    fn list(&self) -> io::Result<Vec<String>>;
    fn len(&self, name: &str) -> io::Result<u64>;
    /// Fills `buf` from `offset`, or fails if the file is too short.
    fn read_at(&self, name: &str, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    /// Creates an empty file. Fails if it exists.
    fn create(&mut self, name: &str) -> io::Result<()>;
    fn write_at(&mut self, name: &str, offset: u64, data: &[u8]) -> io::Result<()>;
    fn set_len(&mut self, name: &str, len: u64) -> io::Result<()>;
    fn sync_file(&mut self, name: &str) -> io::Result<()>;
    fn sync_dir(&mut self) -> io::Result<()>;
}

/// Name of the file whose lock keeps a second process out of the directory.
const LOCK_FILE: &str = "LOCK";

/// A directory on the real file system, locked against other processes while this value lives.
#[derive(Debug)]
pub struct DirFs {
    dir: PathBuf,
    /// The file written last. `fsync` goes through the handle that wrote, because a write-back
    /// error is only certain to be reported to a handle that was open when it happened.
    writing: Option<(String, File)>,
    _lock: File,
}

impl DirFs {
    /// Opens `dir`, creating it if its parent exists.
    ///
    /// Fails with [`io::ErrorKind::WouldBlock`] if another process has it open, and with
    /// [`io::ErrorKind::Unsupported`] where a directory cannot be synced, since a new file could
    /// then vanish in a power cut.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<DirFs> {
        let dir = dir.into();
        let existed = match fs::create_dir(&dir) {
            Ok(()) => false,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => true,
            Err(e) => return Err(e),
        };
        if let Some(parent) = dir.canonicalize()?.parent() {
            match sync_directory(parent) {
                // Someone else made the directory, in a place this user may not read.
                Err(e) if existed && e.kind() == io::ErrorKind::PermissionDenied => {}
                Err(e) => {
                    if !existed {
                        // Otherwise the next call would take the directory for someone else's.
                        let _ = fs::remove_dir(&dir);
                    }
                    return Err(e);
                }
                // Also when it existed, since an earlier run may have stopped before this sync.
                Ok(()) => {}
            }
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(LOCK_FILE))?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => {
                io::Error::new(io::ErrorKind::WouldBlock, "the directory is in use")
            }
            TryLockError::Error(e) => e,
        })?;
        Ok(DirFs {
            dir,
            writing: None,
            _lock: lock,
        })
    }

    fn writer(&mut self, name: &str) -> io::Result<&mut File> {
        if self.writing.as_ref().is_none_or(|(open, _)| open != name) {
            let file = OpenOptions::new().write(true).open(self.dir.join(name))?;
            self.writing = Some((name.to_owned(), file));
        }
        match &mut self.writing {
            Some((_, file)) => Ok(file),
            None => Err(io::Error::other("no open file")),
        }
    }
}

impl ArchiveFs for DirFs {
    fn list(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            // A name that is not UTF-8 is not one of ours.
            if let Ok(name) = entry?.file_name().into_string() {
                names.push(name);
            }
        }
        Ok(names)
    }

    fn len(&self, name: &str) -> io::Result<u64> {
        Ok(fs::metadata(self.dir.join(name))?.len())
    }

    fn read_at(&self, name: &str, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut file = File::open(self.dir.join(name))?;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)
    }

    fn create(&mut self, name: &str) -> io::Result<()> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.dir.join(name))?;
        self.writing = Some((name.to_owned(), file));
        Ok(())
    }

    fn write_at(&mut self, name: &str, offset: u64, data: &[u8]) -> io::Result<()> {
        let file = self.writer(name)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)
    }

    fn set_len(&mut self, name: &str, len: u64) -> io::Result<()> {
        self.writer(name)?.set_len(len)
    }

    fn sync_file(&mut self, name: &str) -> io::Result<()> {
        self.writer(name)?.sync_all()
    }

    fn sync_dir(&mut self) -> io::Result<()> {
        sync_directory(&self.dir)
    }
}

#[cfg(unix)]
fn sync_directory(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "directories cannot be synced on this platform",
    ))
}
