//! Checks of the kernel on every OpenCL device of this machine. They are ignored by default,
//! because most machines have no OpenCL driver:
//!
//!     cargo test -p pow-gpu -- --ignored
//!
//! They hash a fixed, small number of headers and are safe on a hosted machine.

use pow_gpu::{bench, list_devices, self_check, CheckReport, Miner};
use std::time::Duration;

#[test]
#[ignore = "needs an OpenCL device"]
fn every_device_matches_the_cpu() {
    let devices = list_devices().expect("OpenCL works");
    assert!(!devices.is_empty(), "no OpenCL device");
    for (index, device) in devices.iter().enumerate() {
        // 132 and 192 are the shortest and longest headers with three BLAKE3 blocks.
        for header_bytes in [144, 176, 132, 192] {
            let miner = Miner::new(index, header_bytes).expect("the kernel builds");
            assert_eq!(
                self_check(&miner).expect("the device agrees with the CPU"),
                CheckReport {
                    digests: 4096,
                    chain_spec_rows: 99,
                    byte_pairs: 65,
                    searched: 78_193,
                },
                "{device:?}, {header_bytes} bytes"
            );
        }
    }
}

#[test]
#[ignore = "needs an OpenCL device"]
fn other_header_lengths_do_not_build() {
    for header_bytes in [128, 142, 196] {
        let error = Miner::new(0, header_bytes).err().expect("the build fails");
        let log = error.to_string();
        assert!(log.contains("HEADER_BYTES must be"), "{log}");
    }
}

#[test]
#[ignore = "needs an OpenCL device"]
fn a_header_of_the_wrong_length_is_refused() {
    let miner = Miner::new(0, 144).expect("the kernel builds");
    assert!(miner.digests(&[0; 176], 0, 1).is_err());
    assert!(miner.search(&[0; 143], &[0xff; 32], 0, 1).is_err());
}

/// One run of 4,096 hashes with a duration of zero: this checks the accounting, not the speed.
#[test]
#[ignore = "needs an OpenCL device"]
fn bench_counts_one_fixed_run() {
    let miner = Miner::new(0, 144).expect("the kernel builds");
    let mut target = [0xff; 32];
    target[0] = 0x0f; // one hash in 16
    let report = bench(&miner, &target, 4096, Duration::ZERO).expect("the run is plausible");
    assert_eq!((report.hashes, report.run_size), (4096, 4096));
    assert!((128..=384).contains(&report.hits), "{} hits", report.hits);
}

#[test]
#[ignore = "needs an OpenCL device"]
fn a_batch_whose_size_overflows_is_refused() {
    let miner = Miner::new(0, 144).expect("the kernel builds");
    assert!(miner.digests(&[0; 144], 0, usize::MAX / 4 + 2).is_err());
}
