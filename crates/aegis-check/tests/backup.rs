//! The backup comparison and the recovery card (§4.5, §11.1).
//!
//! Account keys and addresses come from the BIP 84 and BIP 86 test vectors
//! (seed "abandon … about", master fingerprint 73c5da0a) and from the
//! BCR-2020-015 account vector (master fingerprint 37b5eed4). The expected
//! card text is written by hand from the fields §4.5 lists.

use aegis_check::address::Network;
use aegis_check::backup::{compare, path_text, BackupError, Difference, Outcome, RecoveryCard};
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::ScriptKind;

const H: u32 = 0x8000_0000;
const BIP84: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const BIP86: &str = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
const OTHER_SEED: &str = "xpub6BkU445MSEBXbPjD3g2c2ch6mn8yy1SXXQUM7EwjgYiq6Wt1NDwDZ45npqWcV8uQC5oi2gHuVukoCoZZyT4HKq8EpotPMqGqxdZRuapCQ23";
const TPUB_VERSION: [u8; 4] = [0x04, 0x35, 0x87, 0xcf];

fn bip84() -> Enrollment {
    Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse(BIP84).unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 + H, H, H],
    }
}

fn bip86() -> Enrollment {
    Enrollment {
        kind: ScriptKind::P2tr,
        xpub: Xpub::parse(BIP86).unwrap(),
        account_path: vec![86 + H, H, H],
        ..bip84()
    }
}

/// Another seed's BIP 84 account 0.
fn other_seed() -> Enrollment {
    Enrollment {
        xpub: Xpub::parse(OTHER_SEED).unwrap(),
        fingerprint: [0x37, 0xb5, 0xee, 0xd4],
        ..bip84()
    }
}

fn differences(restored: &[Enrollment]) -> (usize, Vec<Difference>) {
    match compare(Network::Mainnet, &bip84(), restored).unwrap() {
        Outcome::Fail {
            closest,
            differences,
        } => (closest, differences),
        Outcome::Pass => panic!("passed"),
    }
}

#[test]
fn the_same_account_passes_alone_or_among_others() {
    let pass = Ok(Outcome::Pass);
    assert_eq!(compare(Network::Mainnet, &bip84(), &[bip84()]), pass);
    assert_eq!(
        compare(Network::Mainnet, &bip86(), &[bip84(), bip86()]),
        pass
    );
    // A signer that writes the key as `xpub` and leaves out the parent
    // fingerprint still restored the same account.
    let mut plain = bip84();
    plain.xpub.version = [0x04, 0x88, 0xb2, 0x1e];
    plain.xpub.parent_fingerprint = [0; 4];
    assert_eq!(compare(Network::Mainnet, &bip84(), &[plain]), pass);
}

#[test]
fn each_single_difference_fails_and_is_named() {
    use Difference::*;
    let with = |f: &dyn Fn(&mut Enrollment)| {
        let mut e = bip84();
        f(&mut e);
        differences(&[e]).1
    };
    assert_eq!(with(&|e| e.xpub.version = TPUB_VERSION), [Network]);
    assert_eq!(with(&|e| e.kind = ScriptKind::P2sh), [ScriptType]);
    assert_eq!(with(&|e| e.account_path[1] = 1 + H), [AccountPath]);
    assert_eq!(with(&|e| e.fingerprint[3] ^= 1), [MasterFingerprint]);
    assert_eq!(with(&|e| e.xpub.key = other_seed().xpub.key), [AccountKey]);
    assert_eq!(with(&|e| e.xpub.chain_code[31] ^= 1), [AccountKey]);
}

#[test]
fn the_closest_account_is_the_one_described() {
    use Difference::*;
    // Another seed: nothing else differs in its own BIP 84 account.
    assert_eq!(
        differences(&[other_seed()]),
        (0, vec![MasterFingerprint, AccountKey])
    );
    // On a tie, the first: here one difference each.
    let (mut path, mut kind) = (bip84(), bip84());
    path.account_path[1] = 1 + H;
    kind.kind = ScriptKind::P2sh;
    assert_eq!(
        differences(&[other_seed(), path, kind]),
        (1, vec![AccountPath])
    );
    // The right seed, exporting only its Taproot account, beats another seed's.
    let mut far = other_seed();
    far.kind = ScriptKind::P2pkh;
    far.account_path[0] = 44 + H;
    assert_eq!(
        differences(&[far, bip86()]),
        (1, vec![ScriptType, AccountPath, AccountKey])
    );
}

#[test]
fn a_test_network_account_needs_a_test_network_key() {
    let mut test = bip84();
    test.xpub.version = TPUB_VERSION;
    test.account_path[1] = 1 + H;
    for n in [Network::Testnet, Network::Signet, Network::Regtest] {
        assert_eq!(compare(n, &test, &[test.clone()]), Ok(Outcome::Pass));
        assert_eq!(
            compare(n, &test, &[bip84()]),
            Ok(Outcome::Fail {
                closest: 0,
                differences: vec![Difference::Network, Difference::AccountPath]
            })
        );
        let card = RecoveryCard::new(n, &test).unwrap().to_string();
        // BIP 173: `tb` on testnet and signet; `bcrt` on regtest.
        let (name, hrp) = match n {
            Network::Testnet => ("testnet", "tb1q"),
            Network::Signet => ("signet", "tb1q"),
            _ => ("regtest", "bcrt 1q"),
        };
        assert!(
            card.contains(&format!("Network: Bitcoin {name}\n")),
            "{card}"
        );
        assert!(card.contains(&format!("address: {hrp}")), "{card}");
        assert_eq!(compare(n, &bip84(), &[bip84()]), Err(BackupError::Enrolled));
        assert_eq!(RecoveryCard::new(n, &bip84()), None);
    }
}

#[test]
fn nothing_comparable_is_neither_pass_nor_fail() {
    assert_eq!(
        compare(Network::Mainnet, &bip84(), &[]),
        Err(BackupError::Restored)
    );
    let breaks: [fn(&mut Enrollment); 3] = [
        |e| e.xpub.depth = 2,
        |e| e.xpub.child_number = 1 + H,
        |e| e.xpub.version = [0; 4],
    ];
    for f in breaks {
        let mut e = bip84();
        f(&mut e);
        // Even next to a matching account: the export cannot be trusted.
        assert_eq!(
            compare(Network::Mainnet, &bip84(), &[bip84(), e.clone()]),
            Err(BackupError::Restored)
        );
        assert_eq!(
            compare(Network::Mainnet, &e, &[bip84()]),
            Err(BackupError::Enrolled)
        );
        assert_eq!(RecoveryCard::new(Network::Mainnet, &e), None);
    }
}

#[test]
fn the_card_holds_exactly_the_listed_fields() {
    let card = |e: &Enrollment| RecoveryCard::new(Network::Mainnet, e).unwrap().to_string();
    assert_eq!(
        card(&bip84()),
        "Aegis recovery card\n\
         Network: Bitcoin mainnet\n\
         Script type: Native SegWit, P2WPKH (BIP 84)\n\
         Account path: m/84'/0'/0'\n\
         Master fingerprint: 73c5da0a\n\
         First receive address: bc1q cr8t e4kr 609g cawu tmrz a0j4 xv80 jy8z 306f yu\n"
    );
    assert_eq!(
        card(&bip86()),
        "Aegis recovery card\n\
         Network: Bitcoin mainnet\n\
         Script type: Taproot, P2TR (BIP 86)\n\
         Account path: m/86'/0'/0'\n\
         Master fingerprint: 73c5da0a\n\
         First receive address: bc1p 5cyx nuxm euwu vkwf em96 lqzs zd02 n6xd cjrs 20ca c6yq jjwu dpxq kedr cr\n"
    );
}

#[test]
fn the_card_holds_no_key() {
    for e in [bip84(), bip86()] {
        let text = RecoveryCard::new(Network::Mainnet, &e).unwrap().to_string();
        let packed: String = text.split_whitespace().collect::<String>().to_lowercase();
        for prefix in [
            "xpub", "ypub", "zpub", "tpub", "upub", "vpub", "xprv", "zprv", "tprv",
        ] {
            assert!(!packed.contains(prefix), "{prefix}");
        }
        // Neither the account key, its chain code, nor BIP 86's internal key
        // for 0/0; and no other hex run as long as an x-only key.
        let longest = packed
            .split(|c: char| !c.is_ascii_hexdigit())
            .map(str::len)
            .max()
            .unwrap();
        assert!(longest < 32, "{longest}");
    }
}

#[test]
fn paths_mark_only_hardened_steps() {
    assert_eq!(path_text(&[84 + H, 1 + H, H, 0, 5]), "m/84'/1'/0'/0/5");
}
