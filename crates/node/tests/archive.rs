//! The block archive under power cuts, I/O errors and damage (#86 §2, RFC-006 §6.1).

mod common;

use common::{Cut, Fault, SimDisk, Skip, CUTS};
use node::archive::{BlockArchive, Position, MAX_BLOCK_BYTES};
use node::error::StoreError;
use node::fs::{ArchiveFs, DirFs};
use std::ops::Range;

const GENESIS_ID: [u8; 32] = [7; 32];
/// Small enough that the blocks of [`blocks`] fill several segments.
const SEGMENT_BYTES: u64 = 200;

type Archive = BlockArchive<SimDisk>;

fn open(disk: &SimDisk, durable: Option<Range<Position>>) -> Result<Archive, StoreError> {
    BlockArchive::open(disk.clone(), GENESIS_ID, SEGMENT_BYTES, durable)
}

/// Distinct blocks of 1 to 96 bytes.
fn blocks() -> Vec<Vec<u8>> {
    [40, 1, 96, 17, 64, 33, 8, 72]
        .iter()
        .zip(1u8..)
        .map(|(&len, i)| vec![i; len])
        .collect()
}

fn try_read_all<F: ArchiveFs>(archive: &BlockArchive<F>) -> Result<Vec<Vec<u8>>, StoreError> {
    let mut found = Vec::new();
    let mut at = Position::START;
    while let Some(record) = archive.read(at)? {
        found.push(record.block);
        at = record.next;
    }
    Ok(found)
}

fn read_all<F: ArchiveFs>(archive: &BlockArchive<F>) -> Vec<Vec<u8>> {
    try_read_all(archive).unwrap()
}

/// What the writer knew when it stopped.
#[derive(Debug, Default)]
struct Progress {
    acknowledged: Vec<Vec<u8>>,
    /// The record of the last acknowledged block.
    last: Option<Range<Position>>,
    in_flight: Option<Vec<u8>>,
}

/// Appends all of [`blocks`], stopping at the first error.
fn write_blocks(disk: &SimDisk) -> Progress {
    let mut progress = Progress::default();
    let Ok(mut archive) = open(disk, None) else {
        return progress;
    };
    for block in blocks() {
        let Ok(at) = archive.append(&block) else {
            assert!(matches!(archive.append(b"x"), Err(StoreError::NeedsReopen)));
            progress.in_flight = Some(block);
            break;
        };
        progress.acknowledged.push(block);
        progress.last = Some(at..archive.end());
    }
    progress
}

/// Checks a disk left by an interrupted [`write_blocks`]: every acknowledged block is there, at
/// most the unfinished one follows, what is reported is durable, and appending works.
fn check_recovery(disk: &SimDisk, progress: &Progress) -> Result<(), String> {
    for durable in [None, progress.last.clone()] {
        let disk = disk.after_kill(Fault::Never);
        let mut archive = open(&disk, durable).map_err(|e| format!("open: {e}"))?;
        let found = try_read_all(&archive).map_err(|e| format!("read: {e}"))?;
        let mut with_last = progress.acknowledged.clone();
        with_last.extend(progress.in_flight.clone());
        if found != progress.acknowledged && found != with_last {
            return Err(format!("found {} blocks", found.len()));
        }

        let after = open(
            &disk.after_power_cut(Cut::Nothing, false, Fault::Never),
            None,
        )
        .map_err(|e| format!("open after a second power cut: {e}"))?;
        if try_read_all(&after).ok().as_ref() != Some(&found) {
            return Err("reported a block that was not durable".into());
        }

        let at = archive
            .append(b"after recovery")
            .map_err(|e| format!("append: {e}"))?;
        let last = Some(at..archive.end());
        let reopened = open(&disk, last.clone()).map_err(|e| format!("reopen: {e}"))?;
        let mut expected = found;
        expected.push(b"after recovery".to_vec());
        if try_read_all(&reopened).ok().as_ref() != Some(&expected) {
            return Err("wrong blocks after recovery and append".into());
        }
        let after = disk.after_power_cut(Cut::Nothing, false, Fault::Never);
        let after = open(&after, last).map_err(|e| format!("last open: {e}"))?;
        if try_read_all(&after).ok() != Some(expected) {
            return Err("lost blocks in a power cut after recovery and append".into());
        }
    }
    Ok(())
}

/// Cuts the power at every operation of [`write_blocks`] and returns the first failed recovery.
fn cut_power_everywhere(skip: Skip) -> Result<usize, String> {
    let whole_run = SimDisk::skipping(skip, Fault::Never);
    assert_eq!(write_blocks(&whole_run).acknowledged, blocks());
    let operations = whole_run.changes_made();
    for at in 0..=operations {
        let disk = SimDisk::skipping(skip, Fault::PowerOff(at));
        let progress = write_blocks(&disk);
        for cut in CUTS {
            for keep_names in [false, true] {
                let after = disk.after_power_cut(cut, keep_names, Fault::Never);
                check_recovery(&after, &progress)
                    .map_err(|e| format!("operation {at}, {cut:?}, names {keep_names}: {e}"))?;
            }
        }
        check_recovery(&disk.after_kill(Fault::Never), &progress)
            .map_err(|e| format!("operation {at}, process killed: {e}"))?;
    }
    Ok(operations)
}

#[test]
fn survives_a_power_cut_at_every_operation() {
    let operations = cut_power_everywhere(Skip::Nothing).unwrap();
    // 8 appends of 2 operations, and 5 segments of 4. Records take 20 bytes more than their block,
    // so with 60-byte headers the segments hold 60 + 21, 116, 37 + 84, 53 + 28 and 92 bytes.
    assert_eq!(operations, 8 * 2 + 5 * 4);
}

/// Without these the test above could pass because the simulated disk is too kind.
#[test]
fn power_cut_test_notices_missing_syncs() {
    cut_power_everywhere(Skip::FileSyncs).unwrap_err();
    cut_power_everywhere(Skip::DirSyncs).unwrap_err();
}

#[test]
fn survives_a_second_power_cut_during_recovery() {
    let total = {
        let disk = SimDisk::new(Fault::Never);
        write_blocks(&disk);
        disk.changes_made()
    };
    for first in 0..total {
        let disk = SimDisk::new(Fault::PowerOff(first));
        let progress = write_blocks(&disk);
        for cut in CUTS {
            for second in 0.. {
                let recovering = disk.after_power_cut(cut, true, Fault::PowerOff(second));
                let finished = open(&recovering, progress.last.clone()).is_ok();
                for cut in CUTS {
                    let after = recovering.after_power_cut(cut, false, Fault::Never);
                    check_recovery(&after, &progress).unwrap();
                }
                if finished {
                    break;
                }
            }
        }
    }
}

#[test]
fn recovers_from_an_io_error_at_every_operation() {
    let total = {
        let disk = SimDisk::new(Fault::Never);
        write_blocks(&disk);
        disk.changes_made()
    };
    for at in 0..total {
        let disk = SimDisk::new(Fault::Once(at));
        let progress = write_blocks(&disk);
        assert!(progress.acknowledged.len() < blocks().len());
        // The process may go on, or lose power at once.
        check_recovery(&disk.after_kill(Fault::Never), &progress).unwrap();
        for cut in CUTS {
            let after = disk.after_power_cut(cut, false, Fault::Never);
            check_recovery(&after, &progress).unwrap();
        }
    }
}

/// The kernel can drop data after a failed sync and still show it to the next `open`.
#[test]
fn recovers_from_an_io_error_during_recovery() {
    let total = {
        let disk = SimDisk::new(Fault::Never);
        write_blocks(&disk);
        disk.changes_made()
    };
    for first in 0..total {
        let disk = SimDisk::new(Fault::PowerOff(first));
        let progress = write_blocks(&disk);
        for cut in [None].into_iter().chain(CUTS.map(Some)) {
            for second in 0.. {
                let fault = Fault::Once(second);
                let recovering = match cut {
                    None => disk.after_kill(fault),
                    Some(cut) => disk.after_power_cut(cut, true, fault),
                };
                let finished = open(&recovering, progress.last.clone()).is_ok();
                check_recovery(&recovering, &progress).unwrap_or_else(|e| {
                    panic!("operation {first}, {cut:?}, recovery operation {second}: {e}")
                });
                if finished {
                    break;
                }
            }
        }
    }
}

#[test]
fn refuses_appends_after_an_error_until_reopened() {
    // Opening takes 4 operations, so number 5 is the sync of the first append.
    let disk = SimDisk::new(Fault::Once(5));
    let mut archive = open(&disk, None).unwrap();
    assert!(matches!(archive.append(b"lost"), Err(StoreError::Io(_))));
    assert!(matches!(
        archive.append(b"refused"),
        Err(StoreError::NeedsReopen)
    ));
    assert_eq!(read_all(&archive), Vec::<Vec<u8>>::new());

    let mut archive = open(&disk, None).unwrap();
    archive.append(b"kept").unwrap();
    assert_eq!(read_all(&archive), [b"kept"]);
}

/// Bytes worked out from the format description by a separate Python script.
#[test]
fn format_matches_fixed_bytes() {
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let genesis_id: [u8; 32] = std::array::from_fn(|i| i as u8);
    let first = hex(concat!(
        "505152424c4f434b0100000000000000000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f0000000000000000bfcd6485",
        "50515242010000000b000000c53f296e666972737420626c6f636bb45fc682",
        "505152420100000001000000ea8d15ba00b3ee8796",
    ));
    let second = hex(concat!(
        "505152424c4f434b0100000001000000000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f70000000000000009f4e4376",
        "50515242010000000c000000814566cd6e657874207365676d656e748f216af3",
    ));
    let blocks: [&[u8]; 3] = [b"first block", b"\0", b"next segment"];

    // Two records end at byte 112, so a limit of 112 puts the third in a new segment.
    let disk = SimDisk::new(Fault::Never);
    let mut archive = BlockArchive::open(disk.clone(), genesis_id, 112, None).unwrap();
    let positions = blocks.map(|block| archive.append(block).unwrap());
    assert_eq!(
        positions.map(|p| (p.segment, p.offset)),
        [(0, 60), (0, 91), (1, 60)]
    );
    let files: Vec<_> = disk.contents().into_iter().collect();
    assert_eq!(
        files,
        [
            ("blk00000.dat".into(), first.clone()),
            ("blk00001.dat".into(), second.clone())
        ]
    );

    let disk = SimDisk::holding(&[("blk00000.dat", &first), ("blk00001.dat", &second)]);
    let archive = BlockArchive::open(disk, genesis_id, 112, None).unwrap();
    assert_eq!(read_all(&archive), blocks);
    assert_eq!(archive.read(positions[1]).unwrap().unwrap().block, b"\0");
}

type Files = Vec<(String, Vec<u8>)>;

/// A finished archive: its files, the start of each record, and its end.
fn finished(segment_bytes: u64) -> (Files, Vec<Position>, Position) {
    let disk = SimDisk::new(Fault::Never);
    let mut archive = BlockArchive::open(disk.clone(), GENESIS_ID, segment_bytes, None).unwrap();
    let positions = blocks()
        .iter()
        .map(|block| archive.append(block).unwrap())
        .collect();
    (
        disk.contents().into_iter().collect(),
        positions,
        archive.end(),
    )
}

fn disk_with(files: &[(String, Vec<u8>)]) -> SimDisk {
    let files: Vec<_> = files
        .iter()
        .map(|(name, bytes)| (name.as_str(), &bytes[..]))
        .collect();
    SimDisk::holding(&files)
}

/// Damages every byte of every segment in turn. Reading everything must notice it. The one
/// exception is the last record, which looks like an interrupted write and is cut off. Opening
/// must leave the files alone when it reports an error.
#[test]
fn reports_every_damaged_byte() {
    // Across several segments, then with all records in one.
    for segment_bytes in [SEGMENT_BYTES, 10_000] {
        check_every_damaged_byte(segment_bytes);
    }
}

fn check_every_damaged_byte(segment_bytes: u64) {
    let (files, positions, end) = finished(segment_bytes);
    let last = *positions.last().unwrap();
    for (segment, (_, bytes)) in files.iter().enumerate() {
        for offset in 0..bytes.len() {
            let mut damaged = files.clone();
            damaged[segment].1[offset] ^= 0x10;
            let at = Position {
                segment: segment as u32,
                offset: offset as u64,
            };

            let read = open(&disk_with(&damaged), None).and_then(|archive| {
                let blocks = try_read_all(&archive)?;
                Ok((archive.end(), blocks))
            });
            match read {
                Err(StoreError::Corrupt { .. }) => {}
                Ok((new_end, found)) => {
                    assert!(at >= last, "unnoticed damage at {at}");
                    assert_eq!(new_end, last);
                    assert_eq!(found, blocks()[..blocks().len() - 1]);
                }
                Err(e) => panic!("damage at {at}: {e}"),
            }

            let disk = disk_with(&damaged);
            if open(&disk, None).is_err() {
                assert_eq!(disk.contents().into_iter().collect::<Vec<_>>(), damaged);
            }
        }
    }

    // If the last record was known to be durable, damage to it is reported too.
    for offset in last.offset..end.offset {
        let mut damaged = files.clone();
        damaged.last_mut().unwrap().1[offset as usize] ^= 0x10;
        assert_refused(&damaged, Some(last..end));
    }
}

/// A length outside the limits is an error even in the last record, because its header checksum
/// is good: no interrupted write leaves that.
#[test]
fn reports_impossible_lengths() {
    let (files, ..) = finished(10_000);
    for length in [0, MAX_BLOCK_BYTES as u32 + 1] {
        let mut bytes = files[0].1[..60].to_vec();
        let mut header = b"PQRB\x01\0\0\0".to_vec();
        header.extend_from_slice(&length.to_le_bytes());
        let position = [&0u32.to_le_bytes()[..], &60u64.to_le_bytes()];
        let checksum = node::crc32c::crc32c(&[position[0], position[1], &header]);
        header.extend_from_slice(&checksum.to_le_bytes());
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&[0; 4]);
        let opened = open(&SimDisk::holding(&[("blk00000.dat", &bytes)]), None);
        assert!(
            matches!(opened, Err(StoreError::Corrupt { .. })),
            "{length}"
        );
    }
}

/// Checks that `open` reports corruption and changes nothing.
fn assert_refused(files: &[(String, Vec<u8>)], durable: Option<Range<Position>>) {
    let disk = disk_with(files);
    let opened = open(&disk, durable);
    assert!(
        matches!(opened, Err(StoreError::Corrupt { .. })),
        "{opened:?}"
    );
    assert_eq!(disk.contents().into_iter().collect::<Vec<_>>(), files);
}

/// Every way of cutting the end off the archive is noticed when the durable end is known, for
/// archives of every number of blocks.
#[test]
fn reports_lost_data_before_the_durable_end() {
    for count in 1..=blocks().len() {
        let disk = SimDisk::new(Fault::Never);
        let mut archive = open(&disk, None).unwrap();
        let mut last = Position::START;
        for block in &blocks()[..count] {
            last = archive.append(block).unwrap();
        }
        let last = last..archive.end();
        let files: Vec<_> = disk.contents().into_iter().collect();
        for len in 0..files.last().unwrap().1.len() {
            let mut cut = files.clone();
            cut.last_mut().unwrap().1.truncate(len);
            assert_refused(&cut, Some(last.clone()));
        }
        for left in 0..files.len() {
            assert_refused(&files[..left], Some(last.clone()));
        }
        open(&disk_with(&files), Some(last)).unwrap();
    }
}

/// A range that is not exactly one record cannot come from this archive. Trusting its end could
/// cut a good record off.
#[test]
fn refuses_a_durable_range_that_is_not_a_record() {
    let (files, positions, end) = finished(SEGMENT_BYTES);
    let last = *positions.last().unwrap();
    let after = |at: Position, bytes| Position {
        offset: at.offset + bytes,
        ..at
    };
    for (start, end) in [
        (last, after(last, 50)),
        (last, after(end, 1)),
        (after(last, 1), end),
        (positions[0], positions[2]),
        (positions[1], end),
        (end, end),
        (end, last),
    ] {
        assert_refused(&files, Some(start..end));
    }
    // One that is, though not the last, is fine.
    let archive = open(&disk_with(&files), Some(positions[0]..positions[1])).unwrap();
    assert_eq!((archive.end(), read_all(&archive)), (end, blocks()));
}

/// An earlier segment cut short is noticed even without a durable end, also where the cut falls
/// between two records and when the last segment holds none.
#[test]
fn reports_an_earlier_segment_cut_short() {
    let (files, ..) = finished(SEGMENT_BYTES);
    for last in 1..files.len() {
        let mut files = files[..=last].to_vec();
        for last_len in [files[last].1.len(), 60] {
            files[last].1.truncate(last_len);
            for segment in 0..last {
                for len in 0..files[segment].1.len() {
                    let mut cut = files.clone();
                    cut[segment].1.truncate(len);
                    assert_refused(&cut, None);
                }
            }
        }
    }
}

#[test]
fn reports_a_missing_segment() {
    let (files, ..) = finished(SEGMENT_BYTES);
    for missing in 0..files.len() - 1 {
        let mut files = files.clone();
        files.remove(missing);
        assert!(matches!(
            open(&disk_with(&files), None),
            Err(StoreError::Corrupt { .. })
        ));
    }
}

/// A block may contain a copy of a real record. If the header around it is then lost, the copy
/// must not make an interrupted write look like corruption.
#[test]
fn a_record_inside_a_block_is_not_mistaken_for_one() {
    let (files, ..) = finished(SEGMENT_BYTES);
    let record = files[0].1[60..120].to_vec(); // the first record: 16 + 40 + 4 bytes
    let disk = SimDisk::new(Fault::Never);
    let mut archive = open(&disk, None).unwrap();
    let kept = archive.append(b"kept").unwrap();
    let at = archive.append(&record).unwrap();
    assert_eq!((kept.segment, at.segment), (0, 0));

    let (name, mut bytes) = disk.contents().into_iter().next().unwrap();
    let start = at.offset as usize;
    bytes[start..start + 16].fill(0);
    let archive = open(&SimDisk::holding(&[(&name, &bytes)]), None).unwrap();
    assert_eq!(read_all(&archive), [b"kept"]);
}

#[test]
fn refuses_another_network_and_a_newer_format() {
    let disk = SimDisk::new(Fault::Never);
    open(&disk, None).unwrap().append(b"block").unwrap();
    let other = BlockArchive::open(disk.clone(), [8; 32], SEGMENT_BYTES, None);
    assert!(matches!(other, Err(StoreError::WrongNetwork { found }) if found == GENESIS_ID));

    // Version 2, with the header's checksum made good again.
    let (name, mut bytes) = disk.contents().into_iter().next().unwrap();
    bytes[8] = 2;
    let checksum = node::crc32c::crc32c(&[&bytes[..56]]);
    bytes[56..60].copy_from_slice(&checksum.to_le_bytes());
    let newer = open(&SimDisk::holding(&[(&name, &bytes)]), None);
    assert!(matches!(
        newer,
        Err(StoreError::UnsupportedVersion { version: 2, .. })
    ));
}

#[test]
fn enforces_block_size_limits() {
    let mut archive = open(&SimDisk::new(Fault::Never), None).unwrap();
    for bytes in [0, MAX_BLOCK_BYTES + 1] {
        let refused = archive.append(&vec![1; bytes]);
        assert!(matches!(refused, Err(StoreError::BlockSize { bytes: b }) if b == bytes));
    }
    // A refused block is not an I/O error, and a block may exceed the segment size.
    let largest = vec![1; MAX_BLOCK_BYTES];
    archive.append(&largest).unwrap();
    archive.append(b"next").unwrap();
    assert_eq!(read_all(&archive), [largest, b"next".to_vec()]);
}

#[test]
fn reads_only_positions_it_gave_out() {
    let disk = SimDisk::new(Fault::Never);
    let mut archive = open(&disk, None).unwrap();
    archive.append(b"block").unwrap();
    let end = archive.end();
    assert_eq!(archive.read(end).unwrap(), None);
    for at in [
        Position { offset: 53, ..end },
        Position {
            offset: end.offset + 1,
            ..end
        },
        Position {
            segment: 1,
            offset: 60,
        },
    ] {
        assert!(
            matches!(archive.read(at), Err(StoreError::Corrupt { .. })),
            "{at}"
        );
    }
}

#[test]
fn works_on_a_real_directory() {
    let dir = std::env::temp_dir().join(format!("node-archive-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = |end| BlockArchive::open(DirFs::open(&dir).unwrap(), GENESIS_ID, SEGMENT_BYTES, end);

    let mut archive = open(None).unwrap();
    let positions = blocks()
        .into_iter()
        .map(|block| archive.append(&block).unwrap());
    let start = positions.last().unwrap();
    let end = archive.end();
    let in_use = DirFs::open(&dir).unwrap_err();
    assert_eq!(in_use.kind(), std::io::ErrorKind::WouldBlock);
    drop(archive);

    // An interrupted write: the first 20 bytes of another record.
    let last = dir.join(format!("blk{:05}.dat", end.segment));
    let mut bytes = std::fs::read(&last).unwrap();
    bytes.extend_from_slice(&[0; 20]);
    std::fs::write(&last, &bytes).unwrap();

    let mut archive = open(Some(start..end)).unwrap();
    assert_eq!(archive.end(), end);
    assert_eq!(std::fs::metadata(&last).unwrap().len(), end.offset);
    archive.append(b"more").unwrap();
    let mut expected = blocks();
    expected.push(b"more".to_vec());
    assert_eq!(read_all(&archive), expected);
    drop(archive);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A range that starts at a good record but ends inside the next one would cut that one off.
#[test]
fn refuses_a_durable_range_that_ends_inside_a_record() {
    let disk = SimDisk::new(Fault::Never);
    let mut archive = open(&disk, None).unwrap();
    let start = archive.append(b"first").unwrap();
    let end = Position {
        offset: archive.end().offset + 5,
        ..start
    };
    archive.append(b"second").unwrap();
    let files: Vec<_> = disk.contents().into_iter().collect();
    assert_refused(&files, Some(start..end));
}
