//! The derived genesis block, against the launch tool and the values in the specification.
//!
//! `fixtures/genesis_launch.txt` is written by `tools/genesis-beacon/node_vectors.py`, whose encoder
//! shares no code with this crate. CI checks that the file is what that program writes.

mod common;

use common::{Fault, SimDisk};
use core_types::codec::CodecError;
use core_types::Hash32;
use node::genesis::{GenesisError, LaunchBeacon, NetworkConfig, OpenError};
use node::index::MemoryIndex;
use node::spending::Spending;

fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    let digits = (0..hex.len()).step_by(2);
    digits
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn hash(hex: &str) -> Hash32 {
    bytes(hex).try_into().unwrap()
}

/// Every network of the fixture with its genesis block.
fn launches() -> Vec<(NetworkConfig, Vec<u8>)> {
    let lines = include_str!("fixtures/genesis_launch.txt").lines();
    lines
        .filter_map(
            |line| match line.split(' ').collect::<Vec<_>>().as_slice() {
                ["genesis", time, n_bits, btc, drand, id, block] => Some((
                    NetworkConfig {
                        genesis_time: time.parse().unwrap(),
                        genesis_n_bits: n_bits.parse().unwrap(),
                        beacon: Some(LaunchBeacon {
                            btc_hash: hash(btc),
                            drand_randomness: hash(drand),
                        }),
                        expected_genesis_id: hash(id),
                    },
                    bytes(block),
                )),
                ["n_bits", _, _] => None,
                _ => panic!("{line}"),
            },
        )
        .collect()
}

/// `G-0` of the specification's §8: no `miner_tag`.
fn g0() -> NetworkConfig {
    NetworkConfig {
        genesis_time: 0,
        genesis_n_bits: 0x2010_0000,
        beacon: None,
        expected_genesis_id: hash(
            "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3",
        ),
    }
}

#[test]
fn published_networks() {
    assert!(g0().genesis_block().is_ok());

    // G-2, whose ID is written here from the specification and not from the fixture.
    let g2 = NetworkConfig {
        beacon: Some(LaunchBeacon {
            btc_hash: std::array::from_fn(|i| i as u8),
            drand_randomness: std::array::from_fn(|i| 0xa0 + i as u8),
        }),
        expected_genesis_id: hash(
            "93db1391ff63342dc7c33da01df3e90c1eef2e74300713542fa6b9cd075f0200",
        ),
        ..g0()
    };
    assert!(g2.genesis_block().is_ok());
    assert_eq!(launches()[0].0, g2);
}

#[test]
fn the_node_and_the_launch_tool_derive_the_same_blocks() {
    let launches = launches();
    assert_eq!(launches.len(), 25);
    for (network, block) in launches {
        assert_eq!(network.genesis_block(), Ok(block));
    }
}

#[test]
fn the_node_and_the_launch_tool_accept_the_same_difficulties() {
    let mut seen = [0, 0];
    for line in include_str!("fixtures/genesis_launch.txt").lines() {
        let ["n_bits", n_bits, answer] = line.split(' ').collect::<Vec<_>>()[..] else {
            continue;
        };
        let network = NetworkConfig {
            genesis_n_bits: n_bits.parse().unwrap(),
            expected_genesis_id: [0; 32],
            ..g0()
        };
        let refused = Err(GenesisError::Input(CodecError::NonCanonicalNBits));
        assert_eq!(
            network.genesis_block() != refused,
            answer == "yes",
            "{line}"
        );
        seen[usize::from(answer == "yes")] += 1;
    }
    assert_eq!(seen, [186, 67]);
}

#[test]
fn the_latest_possible_time() {
    let at = |genesis_time| NetworkConfig {
        genesis_time,
        ..g0()
    };
    let last = at(1 << 40).genesis_block();
    assert!(matches!(last, Err(GenesisError::WrongId { .. })));
    let error = at((1 << 40) + 1).genesis_block();
    assert_eq!(
        error,
        Err(GenesisError::Input(CodecError::TimestampOutOfRange))
    );
}

/// One wrong bit in any input, or in the ID, and the node does not start or write anything.
#[test]
fn a_node_does_not_start_on_a_mismatch() {
    let (good, block) = launches().swap_remove(1);
    let beacon = good.beacon.unwrap();
    let mut wrong = vec![
        NetworkConfig {
            genesis_time: good.genesis_time ^ 1,
            ..good
        },
        NetworkConfig {
            genesis_n_bits: good.genesis_n_bits ^ 1,
            ..good
        },
        NetworkConfig {
            beacon: None,
            ..good
        },
        NetworkConfig {
            beacon: Some(LaunchBeacon {
                btc_hash: beacon.drand_randomness,
                drand_randomness: beacon.btc_hash,
            }),
            ..good
        },
    ];
    for byte in 0..32 {
        let flipped = |mut hash: Hash32| {
            hash[byte] ^= 1;
            hash
        };
        let beacons = [
            LaunchBeacon {
                btc_hash: flipped(beacon.btc_hash),
                ..beacon
            },
            LaunchBeacon {
                drand_randomness: flipped(beacon.drand_randomness),
                ..beacon
            },
        ];
        wrong.extend(beacons.map(|beacon| NetworkConfig {
            beacon: Some(beacon),
            ..good
        }));
        wrong.push(NetworkConfig {
            expected_genesis_id: flipped(good.expected_genesis_id),
            ..good
        });
    }
    // Bitcoin's own byte order instead of the displayed one.
    let mut reversed = beacon;
    reversed.btc_hash.reverse();
    wrong.push(NetworkConfig {
        beacon: Some(reversed),
        ..good
    });

    let open = |network: &NetworkConfig, disk: &SimDisk| {
        network.open(
            disk.clone(),
            100_000,
            MemoryIndex::default(),
            Spending::REAL,
        )
    };
    let disk = SimDisk::new(Fault::Never);
    for network in &wrong {
        let error = open(network, &disk).err().unwrap();
        let OpenError::Genesis(GenesisError::WrongId { expected, derived }) = error else {
            panic!("{network:?}: {error}");
        };
        assert_eq!(expected, network.expected_genesis_id);
        assert_ne!(derived, expected);
    }
    assert_eq!(disk.changes_made(), 0);
    let store = open(&good, &disk).unwrap();
    assert_eq!((store.tip(), store.height()), (good.expected_genesis_id, 0));
    drop(store);
    assert_eq!(good.genesis_block(), Ok(block));

    // The disk of one network does not serve another, though each is right in itself.
    let other = launches().swap_remove(2).0;
    assert!(matches!(open(&other, &disk), Err(OpenError::Store(_))));
}

#[test]
fn a_mismatch_shows_both_ids() {
    let error = GenesisError::WrongId {
        expected: [0xab; 32],
        derived: [0x01; 32],
    };
    let text = format!(
        "the launch inputs give the genesis ID {}, but the network expects {}",
        "01".repeat(32),
        "ab".repeat(32)
    );
    assert_eq!(OpenError::Genesis(error).to_string(), text);
}
