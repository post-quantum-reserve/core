//! The block archive under power cuts, I/O errors and damage (#86 §2, RFC-006 §6.1).

mod common;

use common::{Cut, Fault, SimDisk, Skip, CUTS};
use node::archive::{BlockArchive, Position, RecordMark, MAX_BLOCK_BYTES};
use node::error::StoreError;
use node::fs::{ArchiveFs, DirFs};

const GENESIS_ID: [u8; 32] = [7; 32];
/// Small enough that the blocks of [`blocks`] fill several segments.
const SEGMENT_BYTES: u64 = 200;

type Archive = BlockArchive<SimDisk>;

fn open(disk: &SimDisk, durable: Option<RecordMark>) -> Result<Archive, StoreError> {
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
        at = record.mark.end;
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
    last: Option<RecordMark>,
    in_flight: Option<Vec<u8>>,
}

/// Appends all of [`blocks`], stopping at the first error.
fn write_blocks(disk: &SimDisk) -> Progress {
    let mut progress = Progress::default();
    let Ok(mut archive) = open(disk, None) else {
        return progress;
    };
    for block in blocks() {
        let Ok(mark) = archive.append(&block) else {
            assert!(matches!(archive.append(b"x"), Err(StoreError::NeedsReopen)));
            progress.in_flight = Some(block);
            break;
        };
        progress.acknowledged.push(block);
        progress.last = Some(mark);
    }
    progress
}

/// Checks a disk left by an interrupted [`write_blocks`]: every acknowledged block is there, at
/// most the unfinished one follows, what is reported is durable, and appending works.
fn check_recovery(disk: &SimDisk, progress: &Progress) -> Result<(), String> {
    for durable in [None, progress.last] {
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

        let last = archive
            .append(b"after recovery")
            .map_err(|e| format!("append: {e}"))?;
        let last = Some(last);
        let reopened = open(&disk, last).map_err(|e| format!("reopen: {e}"))?;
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
                let finished = open(&recovering, progress.last).is_ok();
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
                let finished = open(&recovering, progress.last).is_ok();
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

/// Bytes worked out from the format description by a separate Python script, which has its own
/// bit-by-bit CRC-32C.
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
        "505152424c4f434b0200000000000000000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f0000000000000000b3ea1fa1",
        "50515242020000000b000000acb86db5666972737420626c6f636bc5ce17d3",
        "505152420200000001000000830a51610002ea105c",
    ));
    let second = hex(concat!(
        "505152424c4f434b0200000001000000000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f7000000002ea105cd6cec414",
        "50515242020000000c000000e8c222166e657874207365676d656e7461d03e6e",
    ));
    let blocks: [&[u8]; 3] = [b"first block", b"\0", b"next segment"];

    // Two records end at byte 112, so a limit of 112 puts the third in a new segment.
    let disk = SimDisk::new(Fault::Never);
    let mut archive = BlockArchive::open(disk.clone(), genesis_id, 112, None).unwrap();
    let marks = blocks.map(|block| archive.append(block).unwrap());
    assert_eq!(
        marks.map(|m| (m.start.segment, m.start.offset)),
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
    let record = archive.read(marks[1].start).unwrap().unwrap();
    assert_eq!((record.mark, &record.block[..]), (marks[1], blocks[1]));
}

type Files = Vec<(String, Vec<u8>)>;

/// A finished archive: its files and the mark of each record.
fn finished(segment_bytes: u64) -> (Files, Vec<RecordMark>) {
    let disk = SimDisk::new(Fault::Never);
    let mut archive = BlockArchive::open(disk.clone(), GENESIS_ID, segment_bytes, None).unwrap();
    let marks: Vec<_> = blocks()
        .iter()
        .map(|block| archive.append(block).unwrap())
        .collect();
    assert_eq!(marks.last().unwrap().end, archive.end());
    (disk.contents().into_iter().collect(), marks)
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
    let (files, marks) = finished(segment_bytes);
    let mark = *marks.last().unwrap();
    let last = mark.start;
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
    for offset in last.offset..mark.end.offset {
        let mut damaged = files.clone();
        damaged.last_mut().unwrap().1[offset as usize] ^= 0x10;
        assert_refused(&damaged, Some(mark));
    }
}

/// A length outside the limits is an error even in the last record, because its header checksum
/// is good: no interrupted write leaves that.
#[test]
fn reports_impossible_lengths() {
    let (files, ..) = finished(10_000);
    for length in [0, MAX_BLOCK_BYTES as u32 + 1] {
        let mut bytes = files[0].1[..60].to_vec();
        let mut header = b"PQRB\x02\0\0\0".to_vec();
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
fn assert_refused(files: &[(String, Vec<u8>)], durable: Option<RecordMark>) {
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
        let mut last = None;
        for block in &blocks()[..count] {
            last = Some(archive.append(block).unwrap());
        }
        let files: Vec<_> = disk.contents().into_iter().collect();
        for len in 0..files.last().unwrap().1.len() {
            let mut cut = files.clone();
            cut.last_mut().unwrap().1.truncate(len);
            assert_refused(&cut, last);
        }
        for left in 0..files.len() {
            assert_refused(&files[..left], last);
        }
        open(&disk_with(&files), last).unwrap();
    }
}

/// A range that is not exactly one record cannot come from this archive. Trusting its end could
/// cut a good record off.
#[test]
fn refuses_a_durable_range_that_is_not_a_record() {
    let (files, marks) = finished(SEGMENT_BYTES);
    let last = *marks.last().unwrap();
    let after = |at: Position, bytes| Position {
        offset: at.offset + bytes,
        ..at
    };
    for (start, end) in [
        (last.start, after(last.start, 50)),
        (last.start, after(last.end, 1)),
        (after(last.start, 1), last.end),
        (marks[0].start, marks[2].start),
        (marks[1].start, last.end),
        (last.end, last.end),
        (last.end, last.start),
        (
            Position {
                offset: 0,
                ..last.start
            },
            last.end,
        ),
    ] {
        let checksum = last.checksum;
        assert_refused(
            &files,
            Some(RecordMark {
                start,
                end,
                checksum,
            }),
        );
    }
    // One that is, though not the last, is fine.
    for mark in marks {
        let archive = open(&disk_with(&files), Some(mark)).unwrap();
        assert_eq!((archive.end(), read_all(&archive)), (last.end, blocks()));
    }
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
    let kept = archive.append(b"kept").unwrap().start;
    let at = archive.append(&record).unwrap().start;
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

    // Version 3, with the header's checksum made good again.
    let (name, mut bytes) = disk.contents().into_iter().next().unwrap();
    bytes[8] = 3;
    let checksum = node::crc32c::crc32c(&[&bytes[..56]]);
    bytes[56..60].copy_from_slice(&checksum.to_le_bytes());
    let newer = open(&SimDisk::holding(&[(&name, &bytes)]), None);
    assert!(matches!(
        newer,
        Err(StoreError::UnsupportedVersion { version: 3, .. })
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
    let marks = blocks()
        .into_iter()
        .map(|block| archive.append(&block).unwrap());
    let last_mark = marks.last().unwrap();
    let end = archive.end();
    let in_use = DirFs::open(&dir).unwrap_err();
    assert_eq!(in_use.kind(), std::io::ErrorKind::WouldBlock);
    drop(archive);

    // An interrupted write: the first 20 bytes of another record.
    let last = dir.join(format!("blk{:05}.dat", end.segment));
    let mut bytes = std::fs::read(&last).unwrap();
    bytes.extend_from_slice(&[0; 20]);
    std::fs::write(&last, &bytes).unwrap();

    let mut archive = open(Some(last_mark)).unwrap();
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
    let mut mark = archive.append(b"first").unwrap();
    mark.end.offset += 5;
    archive.append(b"second").unwrap();
    let files: Vec<_> = disk.contents().into_iter().collect();
    assert_refused(&files, Some(mark));
}

/// The archives of version 1, whose records were not linked, are refused and left alone.
#[test]
fn refuses_the_unlinked_format() {
    // Written by version 1: one block, `block`, on a network with genesis ID 7, 7, ...
    let mut file = b"PQRBLOCK\x01\0\0\0\0\0\0\0".to_vec();
    file.extend([7; 32]);
    file.extend([0; 8]);
    file.extend(node::crc32c::crc32c(&[&file]).to_le_bytes());
    let mut record = b"PQRB\x01\0\0\0\x05\0\0\0".to_vec();
    let position = [&0u32.to_le_bytes()[..], &60u64.to_le_bytes()].concat();
    record.extend(node::crc32c::crc32c(&[&position, &record]).to_le_bytes());
    record.extend(b"block");
    record.extend(node::crc32c::crc32c(&[&record]).to_le_bytes());
    for file in [file.clone(), [file, record].concat()] {
        let files = [("blk00000.dat".to_owned(), file)];
        let disk = disk_with(&files);
        assert!(matches!(
            open(&disk, None),
            Err(StoreError::UnsupportedVersion { version: 1, .. })
        ));
        assert_eq!(disk.contents().into_iter().collect::<Vec<_>>(), files);
    }
}

/// Changing any one block, or the order of two, changes the mark of every later record, also
/// across segments and where all positions stay the same.
#[test]
fn a_mark_depends_on_every_record_before_it() {
    let original: Vec<_> = (0..8u8).map(|i| vec![i; 30]).collect();
    let marks = |blocks: &[Vec<u8>]| -> Vec<RecordMark> {
        let mut archive = open(&SimDisk::new(Fault::Never), None).unwrap();
        let marks = blocks.iter().map(|block| archive.append(block).unwrap());
        marks.collect()
    };
    let expected = marks(&original);
    assert!(expected.last().unwrap().end.segment > 1);
    for at in 0..original.len() {
        let mut changed = original.clone();
        changed[at][7] ^= 1;
        let mut swapped = original.clone();
        let other = (at + 1) % original.len();
        swapped.swap(at, other);
        for (blocks, first) in [(changed, at), (swapped, at.min(other))] {
            for (i, (new, old)) in marks(&blocks).iter().zip(&expected).enumerate() {
                assert_eq!((new.start, new.end), (old.start, old.end));
                assert_eq!(new.checksum == old.checksum, i < first, "{at}, record {i}");
            }
        }
    }
}

/// A mark from another archive is refused even if the record it names is the same block in the
/// same place, and says that the caller's data is what does not fit.
#[test]
fn refuses_a_mark_of_another_archive() {
    let disk = SimDisk::new(Fault::Never);
    let mut archive = open(&disk, None).unwrap();
    let mut other = open(&SimDisk::new(Fault::Never), None).unwrap();
    archive.append(b"ours").unwrap();
    other.append(b"them").unwrap();
    let mark = archive.append(b"both").unwrap();
    let foreign = other.append(b"both").unwrap();
    archive.append(b"later").unwrap();
    assert_eq!((mark.start, mark.end), (foreign.start, foreign.end));
    let before = disk.contents();
    let opened = open(&disk, Some(foreign));
    assert!(matches!(opened, Err(StoreError::IndexCorrupt(_))));
    assert_eq!(disk.contents(), before);
    open(&disk, Some(mark)).unwrap();
}

/// A segment file of another archive is refused, even if it has the right length. The records
/// after it, and an index, only vouch for what the next segment's header says of it.
#[test]
fn refuses_a_segment_of_another_archive() {
    let blocks: Vec<_> = (0..6u8).map(|i| vec![i; 30]).collect();
    let mut changed = blocks.clone();
    changed[0][7] ^= 1;
    let files = |blocks: &[Vec<u8>]| {
        let disk = SimDisk::new(Fault::Never);
        let mut archive = open(&disk, None).unwrap();
        let marks: Vec<_> = blocks.iter().map(|b| archive.append(b).unwrap()).collect();
        (disk.contents(), marks[marks.len() - 1])
    };
    let ((mut ours, mark), (theirs, _)) = (files(&blocks), files(&changed));
    assert!(mark.start.segment > 0);
    ours.insert("blk00000.dat".into(), theirs["blk00000.dat"].clone());
    let ours: Vec<_> = ours.into_iter().collect();
    assert_refused(&ours, None);
    assert_refused(&ours, Some(mark));
}
