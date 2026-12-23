//! Behavioural and spec-boundary tests for `aegis_qr::account` (§4.1 enrollment),
//! derived from published specifications:
//! - `BCR-2020-007` (`crypto-hdkey`, `crypto-keypath`, `crypto-coin-info`)
//! - `BCR-2020-008` (`crypto-eckey`) and `SEC 2` §2.4.1 (`secp256k1` generator `G`)
//! - `BCR-2020-010` (`crypto-output` v1 tag expressions)
//! - `BCR-2020-015` (`crypto-account` v1 descriptor bundles)
//! - `BCR-2023-010` (`output-descriptor` v2 maps) and `BCR-2023-019` (`account-descriptor`)
//! - `BIP 32` (extended key 78-byte serialization & Test Vector 1)
//! - Base58Check (well-known mainnet addresses, recomputed separately with SHA-256)
//! - `BIP 380` / `BIP 383` / `BIP 389` (output descriptors, multisig, multipath)

use aegis_qr::account::{
    base58check_encode, decode_account_ur, decode_hdkey_ur, decode_single_account,
    decode_single_hdkey, is_account_ur_type, AccountError, AccountProgress, AccountScanner,
    AccountScript, CoinNetwork, EnrolledAccount, EnrolledDescriptor, HdKey, KeyPath, PathStep,
};
use aegis_qr::bytewords;
use aegis_qr::cbor::{
    write_array_head, write_bool, write_bytes, write_map_head, write_tag, write_text, write_uint,
    CborError,
};
use aegis_qr::fountain::{FountainEncoder, FountainError};
use aegis_qr::text::hex_decode;
use aegis_qr::ur::{self, Ur, UrEncoder, UrError};

/// Maximum frame length accepted by `aegis-qr` (`2 * MAX_MESSAGE_LEN + 128`).
const MAX_FRAME_LEN: usize = 2 * aegis_qr::MAX_MESSAGE_LEN + 128;

/// `SEC 2` v2.0 §2.4.1 `secp256k1` base point `G` coordinates.
const SEC2_G_X_HEX: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const SEC2_G_Y_HEX: &str = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

/// `BIP 32` Test Vector 1 at `m/0'/1/2'/2` (depth 4, unhardened child index 2).
const BIP32_TV1_M_0H_1_2H_2_XPUB: &str = "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV";

/// `BCR-2020-007` Test Vector 1: master private key (`xprv9s21Zr...`).
const BCR_2020_007_MASTER_XPRV_UR: &str = "ur:hdkey/otadykaxhdclaevswfdmjpfswpwkahcywspsmndwmusoskprbbehetchsnpfcybbmwrhchspfxjeecaahdcxltfszmlyrtdlgmhfcnzcctvwcmkbpsftgonbgauefsehgrqzdmvodizmweemtlaybakiylat";

/// `BCR-2020-010` Test Vector 5: 1-of-2 P2WSH multisig output descriptor.
const BCR_2020_010_MULTISIG_UR: &str = "ur:crypto-output/taadmetaadmtoeadadaolftaaddloxaxhdclaxsbsgptsolkltkndsmskiaelfhhmdimcnmnlgutzotecpsfveylgrbdhptbpsveosaahdcxhnganelacwldjnlschnyfxjyplrllfdrplpswdnbuyctlpwyfmmhgsgtwsrymtldamtaaddyoeadlaaxaeattaaddyoyadlnadwkaewklawktaaddloxaxhdclaoztnnhtwtpslgndfnwpzedrlomnclchrdfsayntlplplojznslfjejecpptlgbgwdaahdcxwtmhnyzmpkkbvdpyvwutglbeahmktyuogusnjonththhdwpsfzvdfpdlcndlkensamtaaddyoeadlfaewkaocyrycmrnvwattaaddyoyadlnaewkaewklawktdbsfttn";

fn sec2_generator_compressed(prefix: u8) -> [u8; 33] {
    let x = hex_decode(SEC2_G_X_HEX).unwrap();
    let mut out = [0u8; 33];
    out[0] = prefix;
    out[1..].copy_from_slice(&x);
    out
}

fn sec2_generator_uncompressed() -> [u8; 65] {
    let x = hex_decode(SEC2_G_X_HEX).unwrap();
    let y = hex_decode(SEC2_G_Y_HEX).unwrap();
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&x);
    out[33..65].copy_from_slice(&y);
    out
}

fn sample_chain_code() -> [u8; 32] {
    let raw =
        hex_decode("4b4693e1f794206ed1355b838da24949a92b63d02e58910bf3bd3d9c242281e6").unwrap();
    raw.try_into().unwrap()
}

/// Independent Base58 decoder (without checksum stripping) used to inspect the
/// 78-byte BIP 32 wire layout produced by `HdKey::to_xpub`.
fn raw_base58_decode(s: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut acc: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = ALPHABET
            .iter()
            .position(|&b| b == c)
            .expect("valid Base58 character") as u32;
        for byte in &mut acc {
            carry += (*byte as u32) * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            acc.push(carry as u8);
            carry >>= 8;
        }
    }
    let leading = s.bytes().take_while(|&b| b == b'1').count();
    let mut out = vec![0u8; leading];
    out.extend(acc.iter().rev());
    out
}

/// Build canonical untagged `crypto-hdkey` CBOR for an account at `m/purpose'/coin'/account'`.
fn build_account_hdkey_cbor(purpose: u32, coin: u32, account: u32) -> Vec<u8> {
    let pubkey = sec2_generator_compressed(0x02);
    let cc = sample_chain_code();
    let mut out = Vec::new();
    write_map_head(&mut out, 4);
    write_uint(&mut out, 3);
    write_bytes(&mut out, &pubkey);
    write_uint(&mut out, 4);
    write_bytes(&mut out, &cc);
    write_uint(&mut out, 6);
    write_tag(&mut out, 304);
    write_map_head(&mut out, 3);
    write_uint(&mut out, 1);
    write_array_head(&mut out, 6);
    write_uint(&mut out, purpose as u64);
    write_bool(&mut out, true);
    write_uint(&mut out, coin as u64);
    write_bool(&mut out, true);
    write_uint(&mut out, account as u64);
    write_bool(&mut out, true);
    write_uint(&mut out, 2);
    write_uint(&mut out, 0x37b5_eed4);
    write_uint(&mut out, 3);
    write_uint(&mut out, 3);
    write_uint(&mut out, 8);
    write_uint(&mut out, 0x0d5d_e1d7);
    out
}

#[test]
fn base58check_preserves_leading_zero_bytes_on_published_addresses() {
    // Satoshi Genesis coinbase P2PKH (1 leading 0x00 byte -> 1 leading '1').
    let genesis = hex_decode("0062e907b15cbf27d5425399ebf6f0fb50ebb88f18").unwrap();
    assert_eq!(
        base58check_encode(&genesis),
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    );

    // Bitcoin Wiki Version 1 P2PKH example.
    let wiki = hex_decode("00010966776006953d5567439e5e39f86a0d273bee").unwrap();
    assert_eq!(
        base58check_encode(&wiki),
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM"
    );

    // All-zero Mainnet P2PKH (21 leading 0x00 bytes -> 21 leading '1's).
    assert_eq!(
        base58check_encode(&[0x00u8; 21]),
        "1111111111111111111114oLvT2"
    );

    // Well-known Mainnet P2SH example, version byte 5 per BIP 13 (0 leading 0x00 bytes -> starts with '3').
    let p2sh = hex_decode("05b472a266d0bd89c13706a4132ccfb16f7c3b9fcb").unwrap();
    assert_eq!(
        base58check_encode(&p2sh),
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
    );
}

#[test]
fn path_step_child_number_enforces_bip32_31_bit_index_bound() {
    assert_eq!(
        PathStep::Index {
            index: 0,
            hardened: false,
        }
        .child_number(),
        Some(0)
    );
    assert_eq!(
        PathStep::Index {
            index: 0,
            hardened: true,
        }
        .child_number(),
        Some(0x8000_0000)
    );
    assert_eq!(
        PathStep::Index {
            index: 0x7fff_ffff,
            hardened: false,
        }
        .child_number(),
        Some(0x7fff_ffff)
    );
    assert_eq!(
        PathStep::Index {
            index: 0x7fff_ffff,
            hardened: true,
        }
        .child_number(),
        Some(0xffff_ffff)
    );
    // 2^31 overflows the 31-bit BIP 32 child index space.
    assert_eq!(
        PathStep::Index {
            index: 0x8000_0000,
            hardened: false,
        }
        .child_number(),
        None
    );
    assert_eq!(
        PathStep::Index {
            index: 0x8000_0000,
            hardened: true,
        }
        .child_number(),
        None
    );
    assert_eq!(
        PathStep::Range {
            low: 0,
            high: 1,
            hardened: false,
        }
        .child_number(),
        None
    );
    assert_eq!(PathStep::Wildcard { hardened: false }.child_number(), None);
    assert_eq!(
        PathStep::Pair {
            external: (0, false),
            internal: (1, false),
        }
        .child_number(),
        None
    );
}

#[test]
fn hdkey_xpub_serialization_matches_bip32_layout_and_refuses_inconsistent_origins() {
    // Reconstruct BIP 32 Test Vector 1 (`m/0'/1/2'/2`) from its 78-byte fields with `depth: None`.
    let raw = raw_base58_decode(BIP32_TV1_M_0H_1_2H_2_XPUB);
    assert_eq!(raw.len(), 82);
    assert_eq!(&raw[0..4], &[0x04, 0x88, 0xB2, 0x1E]);
    assert_eq!(raw[4], 4);
    let pfp: [u8; 4] = raw[5..9].try_into().unwrap();
    assert_eq!(u32::from_be_bytes(raw[9..13].try_into().unwrap()), 2);
    let cc: [u8; 32] = raw[13..45].try_into().unwrap();
    let pubkey: [u8; 33] = raw[45..78].try_into().unwrap();

    let tv1_hd = HdKey {
        key_data: pubkey,
        chain_code: Some(cc),
        network: CoinNetwork::Mainnet,
        origin: Some(KeyPath {
            components: vec![
                PathStep::Index {
                    index: 0,
                    hardened: true,
                },
                PathStep::Index {
                    index: 1,
                    hardened: false,
                },
                PathStep::Index {
                    index: 2,
                    hardened: true,
                },
                PathStep::Index {
                    index: 2,
                    hardened: false,
                },
            ],
            source_fingerprint: None,
            depth: None,
        }),
        children: None,
        parent_fingerprint: Some(pfp),
    };
    assert_eq!(tv1_hd.to_xpub().unwrap(), BIP32_TV1_M_0H_1_2H_2_XPUB);

    // Missing chain code cannot serialize to BIP 32 xpub.
    let mut no_cc = tv1_hd.clone();
    no_cc.chain_code = None;
    assert_eq!(no_cc.to_xpub(), Err(AccountError::MissingChainCode));

    // Depth-0 master public key: valid both when `origin` is `None` and when `origin` is
    // `{components: [], depth: Some(0), source_fingerprint: None}`, provided no parent fp is set.
    let master_none = HdKey {
        key_data: pubkey,
        chain_code: Some(cc),
        network: CoinNetwork::Mainnet,
        origin: None,
        children: None,
        parent_fingerprint: None,
    };
    let master_xpub = master_none.to_xpub().unwrap();
    let master_raw = raw_base58_decode(&master_xpub);
    assert_eq!(&master_raw[0..4], &[0x04, 0x88, 0xB2, 0x1E]);
    assert_eq!(master_raw[4], 0);
    assert_eq!(&master_raw[5..9], &[0, 0, 0, 0]);
    assert_eq!(&master_raw[9..13], &[0, 0, 0, 0]);
    assert_eq!(&master_raw[13..45], &cc);
    assert_eq!(&master_raw[45..78], &pubkey);

    let master_explicit = HdKey {
        origin: Some(KeyPath {
            components: Vec::new(),
            source_fingerprint: None,
            depth: Some(0),
        }),
        ..master_none.clone()
    };
    assert_eq!(master_explicit.to_xpub().unwrap(), master_xpub);

    // Depth-0 keys with stray parent or source fingerprints, or empty components with depth != 0.
    let mut bad_master_pfp = master_none.clone();
    bad_master_pfp.parent_fingerprint = Some(pfp);
    assert_eq!(
        bad_master_pfp.to_xpub(),
        Err(AccountError::IncompleteOrigin)
    );

    let mut bad_explicit_pfp = master_explicit.clone();
    bad_explicit_pfp.parent_fingerprint = Some(pfp);
    assert_eq!(
        bad_explicit_pfp.to_xpub(),
        Err(AccountError::IncompleteOrigin)
    );

    let mut bad_explicit_sfp = master_explicit.clone();
    bad_explicit_sfp.origin.as_mut().unwrap().source_fingerprint = Some(pfp);
    assert_eq!(
        bad_explicit_sfp.to_xpub(),
        Err(AccountError::IncompleteOrigin)
    );

    for bad_depth in [None, Some(1)] {
        let mut empty_non_master = master_explicit.clone();
        empty_non_master.origin.as_mut().unwrap().depth = bad_depth;
        assert_eq!(
            empty_non_master.to_xpub(),
            Err(AccountError::IncompleteOrigin)
        );
    }

    // Depth-1 key: parent_fingerprint and source_fingerprint refer to the same ancestor (master).
    let depth1_base = HdKey {
        key_data: pubkey,
        chain_code: Some(cc),
        network: CoinNetwork::Testnet,
        origin: Some(KeyPath {
            components: vec![PathStep::Index {
                index: 84,
                hardened: true,
            }],
            source_fingerprint: None,
            depth: Some(1),
        }),
        children: None,
        parent_fingerprint: None,
    };
    assert_eq!(
        depth1_base.to_xpub(),
        Err(AccountError::MissingParentFingerprint)
    );

    let mut d1_pfp_only = depth1_base.clone();
    d1_pfp_only.parent_fingerprint = Some(pfp);
    let d1_tpub = d1_pfp_only.to_xpub().unwrap();
    let d1_raw = raw_base58_decode(&d1_tpub);
    assert_eq!(&d1_raw[0..4], &[0x04, 0x35, 0x87, 0xCF]);
    assert_eq!(d1_raw[4], 1);
    assert_eq!(&d1_raw[5..9], &pfp);
    assert_eq!(
        u32::from_be_bytes(d1_raw[9..13].try_into().unwrap()),
        84 | 0x8000_0000
    );

    let mut d1_sfp_only = depth1_base.clone();
    d1_sfp_only.origin.as_mut().unwrap().source_fingerprint = Some(pfp);
    assert_eq!(d1_sfp_only.to_xpub().unwrap(), d1_tpub);

    let mut d1_both_equal = d1_pfp_only.clone();
    d1_both_equal.origin.as_mut().unwrap().source_fingerprint = Some(pfp);
    assert_eq!(d1_both_equal.to_xpub().unwrap(), d1_tpub);

    let mut d1_conflict = d1_pfp_only;
    d1_conflict.origin.as_mut().unwrap().source_fingerprint = Some([0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(
        d1_conflict.to_xpub(),
        Err(AccountError::FingerprintMismatch)
    );

    // Depth >= 2 requires `parent_fingerprint` even when `source_fingerprint` is present.
    let mut d2_missing_pfp = tv1_hd.clone();
    d2_missing_pfp.parent_fingerprint = None;
    d2_missing_pfp.origin = Some(KeyPath {
        components: vec![
            PathStep::Index {
                index: 84,
                hardened: true,
            },
            PathStep::Index {
                index: 0,
                hardened: true,
            },
        ],
        source_fingerprint: Some(pfp),
        depth: Some(2),
    });
    assert_eq!(
        d2_missing_pfp.to_xpub(),
        Err(AccountError::MissingParentFingerprint)
    );

    // Non-index final path step and >255 path depth are rejected.
    let mut wildcard_leaf = depth1_base.clone();
    wildcard_leaf.parent_fingerprint = Some(pfp);
    wildcard_leaf.origin = Some(KeyPath {
        components: vec![PathStep::Wildcard { hardened: false }],
        source_fingerprint: Some(pfp),
        depth: Some(1),
    });
    assert_eq!(wildcard_leaf.to_xpub(), Err(AccountError::InvalidPath));

    let mut huge_origin = tv1_hd;
    huge_origin.origin = Some(KeyPath {
        components: vec![
            PathStep::Index {
                index: 0,
                hardened: false,
            };
            256
        ],
        source_fingerprint: Some(pfp),
        depth: None,
    });
    assert_eq!(huge_origin.to_xpub(), Err(AccountError::InvalidPath));
}

#[test]
fn descriptor_formatting_and_lookup_distinguish_scripts_and_hardening() {
    let desc = EnrolledDescriptor {
        script: AccountScript::P2wpkh,
        network: CoinNetwork::Mainnet,
        master_fingerprint: [0x37, 0xb5, 0xee, 0xd4],
        account_path: vec![84 | 0x8000_0000, 0x8000_0000, 7],
        xpub: BIP32_TV1_M_0H_1_2H_2_XPUB.to_string(),
    };
    assert_eq!(
        desc.to_descriptor_string(),
        format!("wpkh([37b5eed4/84'/0'/7]{BIP32_TV1_M_0H_1_2H_2_XPUB})")
    );

    let acc = EnrolledAccount {
        master_fingerprint: desc.master_fingerprint,
        descriptors: vec![desc.clone()],
    };
    assert_eq!(acc.descriptor(AccountScript::P2wpkh), Some(&desc));
    assert_eq!(acc.descriptor(AccountScript::P2tr), None);
    assert_eq!(acc.descriptor(AccountScript::P2shP2wpkh), None);
    assert_eq!(acc.descriptor(AccountScript::P2pkh), None);
}

#[test]
fn all_six_enrollment_ur_types_enroll_single_keys_and_reject_wrong_tags() {
    for valid in [
        "crypto-account",
        "CRYPTO-ACCOUNT",
        "account-descriptor",
        "ACCOUNT-DESCRIPTOR",
        "crypto-output",
        "CRYPTO-OUTPUT",
        "output-descriptor",
        "OUTPUT-DESCRIPTOR",
        "crypto-hdkey",
        "CRYPTO-HDKEY",
        "hdkey",
        "HDKEY",
    ] {
        assert!(is_account_ur_type(valid), "{valid}");
    }
    for invalid in ["", "crypto-psbt", "psbt", "bytes", "crypto-seed"] {
        assert!(!is_account_ur_type(invalid), "{invalid}");
    }

    let hd_84 = build_account_hdkey_cbor(84, 0, 0);

    // `HdKey::from_cbor` accepts untagged, #6.303, and #6.40303, and refuses any other tag.
    let parsed_untagged = HdKey::from_cbor(&hd_84).unwrap();
    for tag in [303u64, 40303u64] {
        let mut tagged = Vec::new();
        write_tag(&mut tagged, tag);
        tagged.extend_from_slice(&hd_84);
        assert_eq!(HdKey::from_cbor(&tagged).unwrap(), parsed_untagged);
    }
    let mut wrong_hd_tag = Vec::new();
    write_tag(&mut wrong_hd_tag, 304);
    wrong_hd_tag.extend_from_slice(&hd_84);
    assert_eq!(
        HdKey::from_cbor(&wrong_hd_tag),
        Err(AccountError::UnexpectedTag)
    );
    let mut trailing_hd = hd_84.clone();
    trailing_hd.push(0);
    assert_eq!(
        HdKey::from_cbor(&trailing_hd),
        Err(AccountError::Cbor(CborError::TrailingData))
    );

    // `decode_hdkey_ur` accepts `crypto-hdkey` and `hdkey` (either case) and refuses others.
    for t in ["crypto-hdkey", "CRYPTO-HDKEY", "hdkey", "HDKEY"] {
        let u = Ur {
            ur_type: t.to_string(),
            cbor: hd_84.clone(),
        };
        assert_eq!(decode_hdkey_ur(&u).unwrap(), parsed_untagged);
    }
    assert_eq!(
        decode_hdkey_ur(&Ur {
            ur_type: "crypto-account".to_string(),
            cbor: hd_84.clone(),
        }),
        Err(AccountError::UnsupportedUrType)
    );
    assert_eq!(
        decode_account_ur(&Ur {
            ur_type: "crypto-psbt".to_string(),
            cbor: hd_84,
        }),
        Err(AccountError::UnsupportedUrType)
    );

    // `crypto-hdkey` and `hdkey` infer all four BIP 44/49/84/86 single-key scripts from origin.
    for (purpose, expected_script) in [
        (44, AccountScript::P2pkh),
        (49, AccountScript::P2shP2wpkh),
        (84, AccountScript::P2wpkh),
        (86, AccountScript::P2tr),
    ] {
        let cbor = build_account_hdkey_cbor(purpose, 0, 0);
        for ur_type in ["crypto-hdkey", "hdkey"] {
            let text = ur::encode_single(ur_type, &cbor);
            let acc = decode_single_account(&text).unwrap();
            assert_eq!(acc.descriptors.len(), 1);
            assert_eq!(acc.descriptors[0].script, expected_script);
        }
    }

    // `crypto-output` enrolls all four single-key scripts both with and without outer `#6.308`.
    for (purpose, outer_script_tags, expected_script) in [
        (44, &[403u64][..], AccountScript::P2pkh),
        (49, &[400u64, 404][..], AccountScript::P2shP2wpkh),
        (84, &[404u64][..], AccountScript::P2wpkh),
        (86, &[409u64][..], AccountScript::P2tr),
    ] {
        let hd = build_account_hdkey_cbor(purpose, 0, 0);
        for wrap_308 in [false, true] {
            let mut cbor = Vec::new();
            if wrap_308 {
                write_tag(&mut cbor, 308);
            }
            for &st in outer_script_tags {
                write_tag(&mut cbor, st);
            }
            // Test `#6.40303` inside v1 `crypto-output` when `wrap_308` is true, `#6.303` otherwise.
            write_tag(&mut cbor, if wrap_308 { 40303 } else { 303 });
            cbor.extend_from_slice(&hd);
            let acc = decode_single_account(&ur::encode_single("crypto-output", &cbor)).unwrap();
            assert_eq!(acc.descriptors[0].script, expected_script);
        }
    }

    // `crypto-output` rejects untagged non-tag CBOR, unknown outer tag, and trailing bytes.
    let mut empty_map = Vec::new();
    write_map_head(&mut empty_map, 0);
    assert_eq!(
        decode_single_account(&ur::encode_single("crypto-output", &empty_map)),
        Err(AccountError::Cbor(CborError::UnexpectedType))
    );
    let mut bad_co_tag = Vec::new();
    write_tag(&mut bad_co_tag, 999);
    write_uint(&mut bad_co_tag, 0);
    assert_eq!(
        decode_single_account(&ur::encode_single("crypto-output", &bad_co_tag)),
        Err(AccountError::UnexpectedTag)
    );
    let mut co_trailing = Vec::new();
    write_tag(&mut co_trailing, 404);
    write_tag(&mut co_trailing, 303);
    co_trailing.extend_from_slice(&build_account_hdkey_cbor(84, 0, 0));
    co_trailing.push(0);
    assert_eq!(
        decode_single_account(&ur::encode_single("crypto-output", &co_trailing)),
        Err(AccountError::Cbor(CborError::TrailingData))
    );

    // `output-descriptor` (BCR-2023-010) accepts untagged top-level map or `#6.40308`,
    // rejects `#6.308`, trailing bytes, and skipped-only expressions.
    let hd_84 = build_account_hdkey_cbor(84, 0, 0);
    let mut untagged_od = Vec::new();
    write_map_head(&mut untagged_od, 2);
    write_uint(&mut untagged_od, 1);
    write_text(&mut untagged_od, "wpkh(@0)");
    write_uint(&mut untagged_od, 2);
    write_array_head(&mut untagged_od, 1);
    write_tag(&mut untagged_od, 40303);
    untagged_od.extend_from_slice(&hd_84);
    let acc_untagged =
        decode_single_account(&ur::encode_single("output-descriptor", &untagged_od)).unwrap();
    assert_eq!(acc_untagged.descriptors[0].script, AccountScript::P2wpkh);

    let mut wrong_tag_od = Vec::new();
    write_tag(&mut wrong_tag_od, 308);
    wrong_tag_od.extend_from_slice(&untagged_od);
    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &wrong_tag_od)),
        Err(AccountError::UnexpectedTag)
    );

    let mut trailing_od = untagged_od;
    trailing_od.push(0);
    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &trailing_od)),
        Err(AccountError::Cbor(CborError::TrailingData))
    );

    let mut skipped_od = Vec::new();
    write_map_head(&mut skipped_od, 2);
    write_uint(&mut skipped_od, 1);
    write_text(&mut skipped_od, "pk(@0)#nn3klcel");
    write_uint(&mut skipped_od, 2);
    write_array_head(&mut skipped_od, 1);
    write_tag(&mut skipped_od, 40303);
    skipped_od.extend_from_slice(&hd_84);
    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &skipped_od)),
        Err(AccountError::UnsupportedDescriptor)
    );
}

#[test]
fn account_scanner_enforces_frame_bounds_recovers_from_failures_and_resets() {
    let hd_84 = build_account_hdkey_cbor(84, 0, 0);
    let valid_hd_ur = ur::encode_single("hdkey", &hd_84);

    // Empty, whitespace-only, and over-MAX_FRAME_LEN frames are refused with `AccountError::Size`.
    let mut s = AccountScanner::new();
    assert_eq!(s.receive(""), Err(AccountError::Size));
    assert_eq!(s.receive("   \t\r\n "), Err(AccountError::Size));

    let prefix = "ur:crypto-account/";
    let at_max = format!("{prefix}{}", "a".repeat(MAX_FRAME_LEN - prefix.len()));
    assert_eq!(at_max.len(), MAX_FRAME_LEN);
    assert!(matches!(
        s.receive(&at_max),
        Err(AccountError::Ur(UrError::Bytewords(_)))
    ));

    let over_max = format!("{at_max}a");
    assert_eq!(s.receive(&over_max), Err(AccountError::Size));

    // Non-UR text is refused with `UrError::Syntax`.
    assert_eq!(
        s.receive("B$HP010070736274FF"),
        Err(AccountError::Ur(UrError::Syntax))
    );
    assert_eq!(
        s.receive("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"),
        Err(AccountError::Ur(UrError::Syntax))
    );

    // A rejected first UR frame (bad bytewords or unsupported type) does not lock the UR type.
    assert!(matches!(
        s.receive("ur:crypto-account/zzzzzzzz"),
        Err(AccountError::Ur(UrError::Bytewords(_)))
    ));
    assert_eq!(
        s.receive("ur:bytes/aeaeaeae"),
        Err(AccountError::UnsupportedUrType)
    );

    // Multipart scan: reports exact `(received, expected)`, preserves progress across a bad frame,
    // and resets cleanly if `reset()` is called mid-scan.
    let mut bundle = Vec::new();
    write_tag(&mut bundle, 311);
    write_map_head(&mut bundle, 2);
    write_uint(&mut bundle, 1);
    write_uint(&mut bundle, 0x37b5_eed4);
    write_uint(&mut bundle, 2);
    write_array_head(&mut bundle, 1);
    write_tag(&mut bundle, 308);
    write_tag(&mut bundle, 404);
    write_tag(&mut bundle, 303);
    bundle.extend_from_slice(&hd_84);

    let mut enc = UrEncoder::new("crypto-account", &bundle, 25).unwrap();
    let seq_len = enc.seq_len();
    assert!(seq_len > 2);
    let p1 = enc.next_part();
    assert_eq!(
        s.receive(&p1),
        Ok(AccountProgress::Incomplete {
            received: 1,
            expected: Some(seq_len),
        })
    );
    // Mid-scan bad frame returns error while keeping the 1 received fragment.
    assert!(s.receive("ur:crypto-account/2-99/aeaeaeae").is_err());
    assert_eq!(
        s.receive(&enc.next_part()),
        Ok(AccountProgress::Incomplete {
            received: 2,
            expected: Some(seq_len),
        })
    );
    s.reset();
    // After reset(), a single-frame `hdkey` UR (different type) succeeds immediately.
    let expected_acc = decode_single_account(&valid_hd_ur).unwrap();
    assert_eq!(
        s.receive(&valid_hd_ur),
        Ok(AccountProgress::Complete(expected_acc.clone()))
    );
    // Completed scanner keeps returning the enrolled account until `reset()`.
    assert_eq!(
        s.receive("not a ur at all"),
        Ok(AccountProgress::Complete(expected_acc.clone()))
    );
    s.reset();
    assert_eq!(
        s.receive("not a ur at all"),
        Err(AccountError::Ur(UrError::Syntax))
    );

    // Completed UR refused by `decode_account_ur` (private key or multisig) does not wedge scanner.
    for refused_ur in [BCR_2020_007_MASTER_XPRV_UR, BCR_2020_010_MULTISIG_UR] {
        assert!(s.receive(refused_ur).is_err());
        let mut s2 = AccountScanner::new();
        assert!(s2.receive(refused_ur).is_err());
        assert_eq!(
            s2.receive(&valid_hd_ur),
            Ok(AccountProgress::Complete(expected_acc.clone()))
        );
    }

    // Multipart series whose fountain CRC-32 fails resets the scanner for the next scan.
    let mut f_enc = FountainEncoder::new(&bundle, 30, 10, 0);
    let mut s_bad_crc = AccountScanner::new();
    let mut last_err = None;
    for _ in 0..f_enc.seq_len() {
        let mut part = f_enc.next_part();
        part.checksum ^= 1;
        let frame = format!(
            "ur:crypto-account/{}-{}/{}",
            part.seq_num,
            part.seq_len,
            bytewords::encode_minimal(&part.to_cbor())
        );
        if let Err(e) = s_bad_crc.receive(&frame) {
            last_err = Some(e);
        }
    }
    assert_eq!(
        last_err,
        Some(AccountError::Ur(UrError::Fountain(FountainError::Checksum)))
    );
    assert_eq!(
        s_bad_crc.receive(&valid_hd_ur),
        Ok(AccountProgress::Complete(expected_acc))
    );
}

#[test]
fn coininfo_keypath_and_hdkey_maps_enforce_dcbor_keys_tags_and_field_bounds() {
    let pubkey = sec2_generator_compressed(0x02);
    let cc = sample_chain_code();

    // Helper wrapping a raw `use-info` CBOR slice inside a minimal `hdkey` without origin.
    let hdkey_with_use_info = |use_info_cbor: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        write_map_head(&mut out, 3);
        write_uint(&mut out, 3);
        write_bytes(&mut out, &pubkey);
        write_uint(&mut out, 4);
        write_bytes(&mut out, &cc);
        write_uint(&mut out, 5);
        out.extend_from_slice(use_info_cbor);
        out
    };

    // BCR-2020-007 `crypto-coin-info`: empty `{}` defaults to Bitcoin Mainnet;
    // `{1: 0}`, `{2: 0}` -> Mainnet; `{1: 1}`, `{2: 1}` -> Testnet.
    let mut ci_empty_v1 = Vec::new();
    write_tag(&mut ci_empty_v1, 305);
    write_map_head(&mut ci_empty_v1, 0);
    assert_eq!(
        HdKey::from_cbor(&hdkey_with_use_info(&ci_empty_v1))
            .unwrap()
            .network,
        CoinNetwork::Mainnet
    );

    let mut ci_type1_only = Vec::new();
    write_tag(&mut ci_type1_only, 40305);
    write_map_head(&mut ci_type1_only, 1);
    write_uint(&mut ci_type1_only, 1);
    write_uint(&mut ci_type1_only, 1);
    assert_eq!(
        HdKey::from_cbor(&hdkey_with_use_info(&ci_type1_only))
            .unwrap()
            .network,
        CoinNetwork::Testnet
    );

    let mut ci_net1_only = Vec::new();
    write_tag(&mut ci_net1_only, 305);
    write_map_head(&mut ci_net1_only, 1);
    write_uint(&mut ci_net1_only, 2);
    write_uint(&mut ci_net1_only, 1);
    assert_eq!(
        HdKey::from_cbor(&hdkey_with_use_info(&ci_net1_only))
            .unwrap()
            .network,
        CoinNetwork::Testnet
    );

    // Bad coininfo tag, >2 keys, unknown key, unknown network id, and 31-bit SLIP-44 coin bound.
    let mut ci_bad_tag = Vec::new();
    write_tag(&mut ci_bad_tag, 304);
    write_map_head(&mut ci_bad_tag, 0);
    assert_eq!(
        HdKey::from_cbor(&hdkey_with_use_info(&ci_bad_tag)),
        Err(AccountError::UnexpectedTag)
    );

    let mut ci_three_keys = Vec::new();
    write_tag(&mut ci_three_keys, 305);
    write_map_head(&mut ci_three_keys, 3);
    for k in 1..=3 {
        write_uint(&mut ci_three_keys, k);
        write_uint(&mut ci_three_keys, 0);
    }
    assert_eq!(
        HdKey::from_cbor(&hdkey_with_use_info(&ci_three_keys)),
        Err(AccountError::InvalidMapKey)
    );

    let mut ci_unknown_key = Vec::new();
    write_tag(&mut ci_unknown_key, 305);
    write_map_head(&mut ci_unknown_key, 1);
    write_uint(&mut ci_unknown_key, 3);
    write_uint(&mut ci_unknown_key, 0);
    assert_eq!(
        HdKey::from_cbor(&hdkey_with_use_info(&ci_unknown_key)),
        Err(AccountError::InvalidMapKey)
    );

    // At coin_type == 0x8000_0000 key 1 rejects immediately as UnsupportedCoin before reading key 2;
    // at coin_type == 0x7fff_ffff key 1 passes and key 2 = 99 fails with NetworkMismatch.
    for (ct, expected_err) in [
        (0x8000_0000u64, AccountError::UnsupportedCoin),
        (0x7fff_ffffu64, AccountError::NetworkMismatch),
    ] {
        let mut ci = Vec::new();
        write_tag(&mut ci, 305);
        write_map_head(&mut ci, 2);
        write_uint(&mut ci, 1);
        write_uint(&mut ci, ct);
        write_uint(&mut ci, 2);
        write_uint(&mut ci, 99);
        assert_eq!(
            HdKey::from_cbor(&hdkey_with_use_info(&ci)),
            Err(expected_err)
        );
    }

    // Duplicate map key (`3` then `3`) in dCBOR is refused (`k == prev`).
    let mut dup_key_hd = Vec::new();
    write_map_head(&mut dup_key_hd, 2);
    write_uint(&mut dup_key_hd, 3);
    write_bytes(&mut dup_key_hd, &pubkey);
    write_uint(&mut dup_key_hd, 3);
    write_bytes(&mut dup_key_hd, &pubkey);
    assert_eq!(
        HdKey::from_cbor(&dup_key_hd),
        Err(AccountError::InvalidMapKey)
    );

    // Empty map `{}` and 11-entry map in `hdkey` are refused; 10-entry map with all fields succeeds,
    // while `note` (key 10) enforces the 256-byte cap at n / n+1.
    let mut empty_hd = Vec::new();
    write_map_head(&mut empty_hd, 0);
    assert_eq!(
        HdKey::from_cbor(&empty_hd),
        Err(AccountError::InvalidMapKey)
    );

    let build_ten_field_hd = |is_master: bool, note_len: usize| -> Vec<u8> {
        let mut out = Vec::new();
        write_map_head(&mut out, 10);
        write_uint(&mut out, 1);
        write_bool(&mut out, is_master);
        write_uint(&mut out, 2);
        write_bool(&mut out, false);
        write_uint(&mut out, 3);
        write_bytes(&mut out, &pubkey);
        write_uint(&mut out, 4);
        write_bytes(&mut out, &cc);
        write_uint(&mut out, 5);
        write_tag(&mut out, 305);
        write_map_head(&mut out, 1);
        write_uint(&mut out, 2);
        write_uint(&mut out, 1);
        write_uint(&mut out, 6);
        write_tag(&mut out, 304);
        write_map_head(&mut out, 3);
        write_uint(&mut out, 1);
        write_array_head(&mut out, 6);
        write_uint(&mut out, 48);
        write_bool(&mut out, true);
        write_uint(&mut out, 1);
        write_bool(&mut out, true);
        write_uint(&mut out, 0);
        write_bool(&mut out, true);
        write_uint(&mut out, 2);
        write_uint(&mut out, 0x37b5_eed4);
        write_uint(&mut out, 3);
        write_uint(&mut out, 3);
        write_uint(&mut out, 7);
        write_tag(&mut out, 304);
        write_map_head(&mut out, 1);
        write_uint(&mut out, 1);
        write_array_head(&mut out, 3);
        write_array_head(&mut out, 4);
        write_uint(&mut out, 0);
        write_bool(&mut out, false);
        write_uint(&mut out, 1);
        write_bool(&mut out, false);
        write_array_head(&mut out, 0);
        write_bool(&mut out, false);
        write_uint(&mut out, 8);
        write_uint(&mut out, 0x0d5d_e1d7);
        write_uint(&mut out, 9);
        write_text(&mut out, &"a".repeat(256));
        write_uint(&mut out, 10);
        write_text(&mut out, &"b".repeat(note_len));
        out
    };
    let ten_ok = HdKey::from_cbor(&build_ten_field_hd(false, 256)).unwrap();
    assert_eq!(ten_ok.network, CoinNetwork::Testnet);
    assert_eq!(
        HdKey::from_cbor(&build_ten_field_hd(true, 10)),
        Err(AccountError::PrivateKey)
    );
    assert_eq!(
        HdKey::from_cbor(&build_ten_field_hd(false, 257)),
        Err(AccountError::Size)
    );

    let mut eleven_hd = Vec::new();
    write_map_head(&mut eleven_hd, 11);
    for k in 1..=11 {
        write_uint(&mut eleven_hd, k);
        write_uint(&mut eleven_hd, 0);
    }
    assert_eq!(
        HdKey::from_cbor(&eleven_hd),
        Err(AccountError::InvalidMapKey)
    );

    // Missing key_data, 0x00-prefixed 33-byte secret key, wrong key/chain_code lengths,
    // zero parent_fingerprint, and unknown hdkey map key 11.
    let mut missing_key_data = Vec::new();
    write_map_head(&mut missing_key_data, 1);
    write_uint(&mut missing_key_data, 4);
    write_bytes(&mut missing_key_data, &cc);
    assert_eq!(
        HdKey::from_cbor(&missing_key_data),
        Err(AccountError::MissingField)
    );

    let mut zero_prefixed_hd = Vec::new();
    write_map_head(&mut zero_prefixed_hd, 1);
    write_uint(&mut zero_prefixed_hd, 3);
    let mut secret33 = [0x11u8; 33];
    secret33[0] = 0x00;
    write_bytes(&mut zero_prefixed_hd, &secret33);
    assert_eq!(
        HdKey::from_cbor(&zero_prefixed_hd),
        Err(AccountError::PrivateKey)
    );

    for bad_key_len in [32usize, 34] {
        let mut bad_kd = Vec::new();
        write_map_head(&mut bad_kd, 1);
        write_uint(&mut bad_kd, 3);
        write_bytes(&mut bad_kd, &vec![0x02u8; bad_key_len]);
        assert_eq!(
            HdKey::from_cbor(&bad_kd),
            Err(AccountError::InvalidPublicKey)
        );
    }

    for bad_cc_len in [31usize, 33] {
        let mut bad_cc = Vec::new();
        write_map_head(&mut bad_cc, 2);
        write_uint(&mut bad_cc, 3);
        write_bytes(&mut bad_cc, &pubkey);
        write_uint(&mut bad_cc, 4);
        write_bytes(&mut bad_cc, &vec![0xaa; bad_cc_len]);
        assert_eq!(
            HdKey::from_cbor(&bad_cc),
            Err(AccountError::MissingChainCode)
        );
    }

    let mut zero_pfp = Vec::new();
    write_map_head(&mut zero_pfp, 2);
    write_uint(&mut zero_pfp, 3);
    write_bytes(&mut zero_pfp, &pubkey);
    write_uint(&mut zero_pfp, 8);
    write_uint(&mut zero_pfp, 0);
    assert_eq!(
        HdKey::from_cbor(&zero_pfp),
        Err(AccountError::MissingParentFingerprint)
    );

    let mut unknown_hd_key = Vec::new();
    write_map_head(&mut unknown_hd_key, 2);
    write_uint(&mut unknown_hd_key, 3);
    write_bytes(&mut unknown_hd_key, &pubkey);
    write_uint(&mut unknown_hd_key, 11);
    write_uint(&mut unknown_hd_key, 0);
    assert_eq!(
        HdKey::from_cbor(&unknown_hd_key),
        Err(AccountError::InvalidMapKey)
    );
}

#[test]
fn keypath_components_and_origin_depth_rules_cover_all_step_shapes_and_bounds() {
    let pubkey = sec2_generator_compressed(0x03);

    let wrap_origin = |origin_cbor: &[u8], with_pfp: bool| -> Vec<u8> {
        let mut out = Vec::new();
        write_map_head(&mut out, if with_pfp { 3 } else { 2 });
        write_uint(&mut out, 3);
        write_bytes(&mut out, &pubkey);
        write_uint(&mut out, 6);
        out.extend_from_slice(origin_cbor);
        if with_pfp {
            write_uint(&mut out, 8);
            write_uint(&mut out, 0x0d5d_e1d7);
        }
        out
    };

    // Wrong keypath tag, map count 0 / 4, unknown key 4, and missing required `components` (key 1).
    let mut kp_bad_tag = Vec::new();
    write_tag(&mut kp_bad_tag, 305);
    write_map_head(&mut kp_bad_tag, 1);
    write_uint(&mut kp_bad_tag, 1);
    write_array_head(&mut kp_bad_tag, 0);
    assert_eq!(
        HdKey::from_cbor(&wrap_origin(&kp_bad_tag, false)),
        Err(AccountError::UnexpectedTag)
    );

    let mut kp_empty_map = Vec::new();
    write_tag(&mut kp_empty_map, 304);
    write_map_head(&mut kp_empty_map, 0);
    assert_eq!(
        HdKey::from_cbor(&wrap_origin(&kp_empty_map, false)),
        Err(AccountError::InvalidMapKey)
    );

    let mut kp_four_keys = Vec::new();
    write_tag(&mut kp_four_keys, 304);
    write_map_head(&mut kp_four_keys, 4);
    write_uint(&mut kp_four_keys, 1);
    write_array_head(&mut kp_four_keys, 0);
    write_uint(&mut kp_four_keys, 2);
    write_uint(&mut kp_four_keys, 1);
    write_uint(&mut kp_four_keys, 3);
    write_uint(&mut kp_four_keys, 0);
    write_uint(&mut kp_four_keys, 4);
    write_uint(&mut kp_four_keys, 0);
    assert_eq!(
        HdKey::from_cbor(&wrap_origin(&kp_four_keys, false)),
        Err(AccountError::InvalidMapKey)
    );

    let mut kp_unknown_key = Vec::new();
    write_tag(&mut kp_unknown_key, 304);
    write_map_head(&mut kp_unknown_key, 1);
    write_uint(&mut kp_unknown_key, 4);
    write_uint(&mut kp_unknown_key, 0);
    assert_eq!(
        HdKey::from_cbor(&wrap_origin(&kp_unknown_key, false)),
        Err(AccountError::InvalidMapKey)
    );

    let mut kp_no_components = Vec::new();
    write_tag(&mut kp_no_components, 304);
    write_map_head(&mut kp_no_components, 1);
    write_uint(&mut kp_no_components, 2);
    write_uint(&mut kp_no_components, 0x37b5_eed4);
    assert_eq!(
        HdKey::from_cbor(&wrap_origin(&kp_no_components, false)),
        Err(AccountError::MissingField)
    );

    // Empty components `{1: []}` without source_fingerprint requires `depth == Some(0)`.
    let mut kp_empty_no_fp = Vec::new();
    write_tag(&mut kp_empty_no_fp, 304);
    write_map_head(&mut kp_empty_no_fp, 1);
    write_uint(&mut kp_empty_no_fp, 1);
    write_array_head(&mut kp_empty_no_fp, 0);
    assert_eq!(
        HdKey::from_cbor(&wrap_origin(&kp_empty_no_fp, false)),
        Err(AccountError::MissingMasterFingerprint)
    );

    let mut kp_depth0 = Vec::new();
    write_tag(&mut kp_depth0, 304);
    write_map_head(&mut kp_depth0, 2);
    write_uint(&mut kp_depth0, 1);
    write_array_head(&mut kp_depth0, 0);
    write_uint(&mut kp_depth0, 3);
    write_uint(&mut kp_depth0, 0);
    assert!(HdKey::from_cbor(&wrap_origin(&kp_depth0, false)).is_ok());
    // A master key has no parent, so depth 0 with parent_fingerprint is contradictory. Refusing
    // depth 0 with source_fingerprint, and accepting `{1: [], 3: 0}` without one above, are this
    // decoder's own rules: the BCR-2020-007 CDDL requires source_fingerprint on empty components.
    assert_eq!(
        HdKey::from_cbor(&wrap_origin(&kp_depth0, true)),
        Err(AccountError::IncompleteOrigin)
    );

    let mut kp_depth0_with_sfp = Vec::new();
    write_tag(&mut kp_depth0_with_sfp, 304);
    write_map_head(&mut kp_depth0_with_sfp, 3);
    write_uint(&mut kp_depth0_with_sfp, 1);
    write_array_head(&mut kp_depth0_with_sfp, 0);
    write_uint(&mut kp_depth0_with_sfp, 2);
    write_uint(&mut kp_depth0_with_sfp, 0x37b5_eed4);
    write_uint(&mut kp_depth0_with_sfp, 3);
    write_uint(&mut kp_depth0_with_sfp, 0);
    assert_eq!(
        HdKey::from_cbor(&wrap_origin(&kp_depth0_with_sfp, false)),
        Err(AccountError::IncompleteOrigin)
    );

    // Partial origin (`depth > components.len()`, e.g. depth 255 on 1 step) parses in `HdKey` per
    // BCR-2020-007, whereas depth 256 overflows `u8`, and `decode_account_ur` refuses partial origins.
    let mut kp_partial = Vec::new();
    write_tag(&mut kp_partial, 304);
    write_map_head(&mut kp_partial, 3);
    write_uint(&mut kp_partial, 1);
    write_array_head(&mut kp_partial, 2);
    write_uint(&mut kp_partial, 0x7fff_ffff);
    write_bool(&mut kp_partial, true);
    write_uint(&mut kp_partial, 2);
    write_uint(&mut kp_partial, 0x37b5_eed4);
    write_uint(&mut kp_partial, 3);
    write_uint(&mut kp_partial, 255);
    let partial_hd = HdKey::from_cbor(&wrap_origin(&kp_partial, true)).unwrap();
    assert_eq!(partial_hd.origin.unwrap().depth, Some(255));

    // 16 `Pair` steps (16 array items <= 32) succeeds; 17 `Pair` steps (17 <= 32) hits `MAX_PATH_DEPTH`.
    for (pair_count, ok) in [(16usize, true), (17, false)] {
        let mut kp_pairs = Vec::new();
        write_tag(&mut kp_pairs, 304);
        write_map_head(&mut kp_pairs, 1);
        write_uint(&mut kp_pairs, 1);
        write_array_head(&mut kp_pairs, pair_count as u64);
        for _ in 0..pair_count {
            write_array_head(&mut kp_pairs, 4);
            write_uint(&mut kp_pairs, 0x7fff_ffff);
            write_bool(&mut kp_pairs, false);
            write_uint(&mut kp_pairs, 0x7fff_fffe);
            write_bool(&mut kp_pairs, true);
        }
        let got = HdKey::from_cbor(&wrap_origin(&kp_pairs, false)).map(|_| ());
        assert_eq!(
            got,
            if ok {
                Ok(())
            } else {
                Err(AccountError::InvalidPath)
            },
            "pair_count = {pair_count}"
        );
    }

    // 33-item array (> MAX_PATH_DEPTH * 2), dangling index/wildcard/range, out-of-range indices,
    // inverted/equal ranges, wrong sub-array arity (1 or 3), and text component item.
    let bad_component_arrays: Vec<Vec<u8>> = {
        let mut cases = Vec::new();

        // 33 items.
        let mut c = Vec::new();
        write_array_head(&mut c, 33);
        cases.push(c);

        // Dangling index `[0]`.
        let mut c = Vec::new();
        write_array_head(&mut c, 1);
        write_uint(&mut c, 0);
        cases.push(c);

        // Index == HARDENED `[0x8000_0000, false]`.
        let mut c = Vec::new();
        write_array_head(&mut c, 2);
        write_uint(&mut c, 0x8000_0000);
        write_bool(&mut c, false);
        cases.push(c);

        // Dangling wildcard `[[]]`.
        let mut c = Vec::new();
        write_array_head(&mut c, 1);
        write_array_head(&mut c, 0);
        cases.push(c);

        // Dangling range `[[0, 1]]`.
        let mut c = Vec::new();
        write_array_head(&mut c, 1);
        write_array_head(&mut c, 2);
        write_uint(&mut c, 0);
        write_uint(&mut c, 1);
        cases.push(c);

        // Equal range `[[3, 3], false]`, inverted `[[4, 3], false]`, and `high == HARDENED`.
        for (lo, hi) in [
            (3u64, 3u64),
            (4, 3),
            (0x8000_0000, 0x8000_0001),
            (0, 0x8000_0000),
        ] {
            let mut c = Vec::new();
            write_array_head(&mut c, 2);
            write_array_head(&mut c, 2);
            write_uint(&mut c, lo);
            write_uint(&mut c, hi);
            write_bool(&mut c, false);
            cases.push(c);
        }

        // Pair with `ext_idx == HARDENED` or `int_idx == HARDENED`.
        for (ext, int) in [(0x8000_0000u64, 1u64), (0, 0x8000_0000)] {
            let mut c = Vec::new();
            write_array_head(&mut c, 1);
            write_array_head(&mut c, 4);
            write_uint(&mut c, ext);
            write_bool(&mut c, false);
            write_uint(&mut c, int);
            write_bool(&mut c, false);
            cases.push(c);
        }

        // Sub-array length 1 and 3, plus a text element inside components.
        for sub_len in [1u64, 3] {
            let mut c = Vec::new();
            write_array_head(&mut c, 1);
            write_array_head(&mut c, sub_len);
            for _ in 0..sub_len {
                write_uint(&mut c, 0);
            }
            cases.push(c);
        }
        let mut c = Vec::new();
        write_array_head(&mut c, 1);
        write_text(&mut c, "m");
        cases.push(c);

        cases
    };

    for (idx, arr_cbor) in bad_component_arrays.iter().enumerate() {
        let mut kp = Vec::new();
        write_tag(&mut kp, 304);
        write_map_head(&mut kp, 1);
        write_uint(&mut kp, 1);
        kp.extend_from_slice(arr_cbor);
        assert_eq!(
            HdKey::from_cbor(&wrap_origin(&kp, false)),
            Err(AccountError::InvalidPath),
            "bad component case {idx}"
        );
    }

    // Valid max-bound Range `[0x7fff_fffe, 0x7fff_ffff]'` and hardened Wildcard `*'`.
    let mut kp_max_range = Vec::new();
    write_tag(&mut kp_max_range, 304);
    write_map_head(&mut kp_max_range, 1);
    write_uint(&mut kp_max_range, 1);
    write_array_head(&mut kp_max_range, 4);
    write_array_head(&mut kp_max_range, 2);
    write_uint(&mut kp_max_range, 0x7fff_fffe);
    write_uint(&mut kp_max_range, 0x7fff_ffff);
    write_bool(&mut kp_max_range, true);
    write_array_head(&mut kp_max_range, 0);
    write_bool(&mut kp_max_range, true);
    let parsed_range = HdKey::from_cbor(&wrap_origin(&kp_max_range, false)).unwrap();
    assert_eq!(
        parsed_range.origin.unwrap().components,
        vec![
            PathStep::Range {
                low: 0x7fff_fffe,
                high: 0x7fff_ffff,
                hardened: true,
            },
            PathStep::Wildcard { hardened: true },
        ]
    );

    // `bip44_coin_network_from_path`: all five purposes (44, 48, 49, 84, 86) infer Testnet on `1'`
    // and reject `60'`, while non-BIP44 (`45'`), 1-step (`[84']`), unhardened purpose (`[84, 60']`),
    // and unhardened coin (`[84', 1]`) do not trigger BIP44 coin inference.
    for purpose in [44u64, 48, 49, 84, 86] {
        let test_hd = HdKey::from_cbor(&build_account_hdkey_cbor(purpose as u32, 1, 0)).unwrap();
        assert_eq!(test_hd.network, CoinNetwork::Testnet);
        assert_eq!(
            HdKey::from_cbor(&build_account_hdkey_cbor(purpose as u32, 60, 0)),
            Err(AccountError::UnsupportedCoin)
        );
    }

    for non_bip44_steps in [
        vec![(45u64, true), (60, true)],
        vec![(84, true)],
        vec![(84, false), (60, true)],
        vec![(84, true), (1, false)],
    ] {
        let mut kp = Vec::new();
        write_tag(&mut kp, 304);
        write_map_head(&mut kp, 1);
        write_uint(&mut kp, 1);
        write_array_head(&mut kp, (non_bip44_steps.len() * 2) as u64);
        for (idx, hard) in non_bip44_steps {
            write_uint(&mut kp, idx);
            write_bool(&mut kp, hard);
        }
        let hd = HdKey::from_cbor(&wrap_origin(&kp, false)).unwrap();
        assert_eq!(hd.network, CoinNetwork::Mainnet);
    }
}

#[test]
fn v1_account_bundles_validate_all_skipped_descriptor_and_key_forms() {
    let valid_wpkh_entry = {
        let mut e = Vec::new();
        write_tag(&mut e, 308);
        write_tag(&mut e, 404);
        write_tag(&mut e, 303);
        e.extend_from_slice(&build_account_hdkey_cbor(84, 0, 0));
        e
    };

    let bundle_two = |second_entry_without_308: &[u8]| -> String {
        let mut acc = Vec::new();
        write_tag(&mut acc, 311);
        write_map_head(&mut acc, 2);
        write_uint(&mut acc, 1);
        write_uint(&mut acc, 0x37b5_eed4);
        write_uint(&mut acc, 2);
        write_array_head(&mut acc, 2);
        acc.extend_from_slice(&valid_wpkh_entry);
        write_tag(&mut acc, 308);
        acc.extend_from_slice(second_entry_without_308);
        ur::encode_single("crypto-account", &acc)
    };

    let ec_02 = sec2_generator_compressed(0x02);
    let ec_03 = sec2_generator_compressed(0x03);
    let ec_04 = sec2_generator_uncompressed();

    let mk_eckey = |tag: u64, curve: Option<u64>, is_priv: Option<bool>, key: Option<&[u8]>| {
        let mut e = Vec::new();
        write_tag(&mut e, tag);
        let count =
            u64::from(curve.is_some()) + u64::from(is_priv.is_some()) + u64::from(key.is_some());
        write_map_head(&mut e, count);
        if let Some(c) = curve {
            write_uint(&mut e, 1);
            write_uint(&mut e, c);
        }
        if let Some(p) = is_priv {
            write_uint(&mut e, 2);
            write_bool(&mut e, p);
        }
        if let Some(k) = key {
            write_uint(&mut e, 3);
            write_bytes(&mut e, k);
        }
        e
    };

    let mk_multikey = |threshold: u64, keys: &[Vec<u8>]| -> Vec<u8> {
        let mut m = Vec::new();
        write_map_head(&mut m, 2);
        write_uint(&mut m, 1);
        write_uint(&mut m, threshold);
        write_uint(&mut m, 2);
        write_array_head(&mut m, keys.len() as u64);
        for k in keys {
            m.extend_from_slice(k);
        }
        m
    };

    let key_a = mk_eckey(306, Some(0), Some(false), Some(&ec_02));
    let key_b = mk_eckey(40306, None, None, Some(&ec_03));
    let key_uncomp = mk_eckey(306, Some(0), None, Some(&ec_04));
    let multi_2 = mk_multikey(2, &[key_a.clone(), key_b.clone()]);

    // Every valid non-single-key BCR-2020-010 expression is consumed and skipped cleanly.
    let mut valid_skipped_exprs: Vec<Vec<u8>> = Vec::new();

    // `pk(eckey 02)`, `combo(eckey 03)`, `cosigner(eckey 04 uncompressed)`.
    for (tag, k) in [(402u64, &key_a), (405, &key_b), (410, &key_uncomp)] {
        let mut e = Vec::new();
        write_tag(&mut e, tag);
        e.extend_from_slice(k);
        valid_skipped_exprs.push(e);
    }

    // `pkh(eckey)` / `wpkh(eckey)` / `tr(eckey)` / `sh(wpkh(eckey))` evaluate to `None` (non-HD).
    for tags in [&[403u64][..], &[404][..], &[409][..], &[400, 404][..]] {
        let mut e = Vec::new();
        for &t in tags {
            write_tag(&mut e, t);
        }
        e.extend_from_slice(&key_a);
        valid_skipped_exprs.push(e);
    }

    // Bare `multi`/`sortedmulti`, `sh(multi)`/`sh(sortedmulti)`, `wsh(multi)`/`wsh(sortedmulti)`,
    // and `sh(wsh(multi))`/`sh(wsh(sortedmulti))`, plus `20`-key `MAX_MULTI_KEYS` bound.
    for tags in [
        &[406u64][..],
        &[407][..],
        &[400, 406][..],
        &[400, 407][..],
        &[401, 406][..],
        &[401, 407][..],
        &[400, 401, 406][..],
        &[400, 401, 407][..],
    ] {
        let mut e = Vec::new();
        for &t in tags {
            write_tag(&mut e, t);
        }
        e.extend_from_slice(&multi_2);
        valid_skipped_exprs.push(e);
    }
    let twenty_keys: Vec<Vec<u8>> = (0..20).map(|_| key_a.clone()).collect();
    let mut max_multi = Vec::new();
    write_tag(&mut max_multi, 401);
    write_tag(&mut max_multi, 406);
    max_multi.extend_from_slice(&mk_multikey(1, &twenty_keys));
    valid_skipped_exprs.push(max_multi);

    // `raw(bytes)` (`#6.408`) and top-level `crypto-address` (`#6.307` and `#6.40307`).
    let mut raw_expr = Vec::new();
    write_tag(&mut raw_expr, 408);
    write_bytes(&mut raw_expr, &[0x6a, 0x04, 1, 2, 3, 4]);
    valid_skipped_exprs.push(raw_expr);

    for addr_tag in [307u64, 40307] {
        let mut addr_expr = Vec::new();
        write_tag(&mut addr_expr, addr_tag);
        write_map_head(&mut addr_expr, 3);
        write_uint(&mut addr_expr, 1);
        write_tag(&mut addr_expr, 305);
        write_map_head(&mut addr_expr, 2);
        write_uint(&mut addr_expr, 1);
        write_uint(&mut addr_expr, 0);
        write_uint(&mut addr_expr, 2);
        write_uint(&mut addr_expr, 0);
        write_uint(&mut addr_expr, 2);
        write_uint(&mut addr_expr, 0);
        write_uint(&mut addr_expr, 3);
        write_bytes(&mut addr_expr, &[0x11u8; 20]);
        valid_skipped_exprs.push(addr_expr);
    }

    for (idx, expr) in valid_skipped_exprs.iter().enumerate() {
        let acc = decode_single_account(&bundle_two(expr))
            .unwrap_or_else(|e| panic!("valid skipped v1 expr {idx} failed: {e:?}"));
        assert_eq!(acc.descriptors.len(), 1);
        assert_eq!(acc.descriptors[0].script, AccountScript::P2wpkh);
    }

    // Malformed skipped v1 entries must fail the entire `crypto-account` bundle closed.
    let check_rejected = |expr: Vec<u8>, want: AccountError| {
        assert_eq!(decode_single_account(&bundle_two(&expr)), Err(want));
    };

    // `eckey` rejections: `is_priv: true`, missing `data`, map count 0 / 4, unknown key, bad SEC1.
    let wrap_pk = |k: Vec<u8>| {
        let mut e = Vec::new();
        write_tag(&mut e, 402);
        e.extend_from_slice(&k);
        e
    };
    check_rejected(
        wrap_pk(mk_eckey(306, None, Some(true), Some(&ec_02))),
        AccountError::PrivateKey,
    );
    check_rejected(
        wrap_pk(mk_eckey(306, Some(0), Some(false), None)),
        AccountError::MissingField,
    );
    check_rejected(
        wrap_pk(mk_eckey(306, None, None, None)),
        AccountError::InvalidMapKey,
    );
    let mut ec_four = Vec::new();
    write_tag(&mut ec_four, 306);
    write_map_head(&mut ec_four, 4);
    for k in 1..=4 {
        write_uint(&mut ec_four, k);
        write_uint(&mut ec_four, 0);
    }
    check_rejected(wrap_pk(ec_four), AccountError::InvalidMapKey);

    let mut ec_unknown_key = Vec::new();
    write_tag(&mut ec_unknown_key, 306);
    write_map_head(&mut ec_unknown_key, 1);
    write_uint(&mut ec_unknown_key, 4);
    write_uint(&mut ec_unknown_key, 0);
    check_rejected(wrap_pk(ec_unknown_key), AccountError::InvalidMapKey);

    for bad_pub in [
        vec![0x02u8; 31],
        vec![0x02u8; 34],
        vec![0x04u8; 33],
        vec![0x04u8; 64],
        vec![0x04u8; 66],
        vec![0x02u8; 65],
        vec![0x05u8; 65],
    ] {
        check_rejected(
            wrap_pk(mk_eckey(306, None, None, Some(&bad_pub))),
            AccountError::InvalidPublicKey,
        );
    }

    // Unknown key-exp tag inside `pk(...)`.
    let mut bad_key_tag = Vec::new();
    write_tag(&mut bad_key_tag, 402);
    write_tag(&mut bad_key_tag, 999);
    write_map_head(&mut bad_key_tag, 0);
    check_rejected(bad_key_tag, AccountError::UnexpectedTag);

    // `multikey` rejections: map count 1 / 3, wrong key 3, 0 keys, 21 keys, private 2nd key.
    let wrap_multi = |body: Vec<u8>| {
        let mut e = Vec::new();
        write_tag(&mut e, 406);
        e.extend_from_slice(&body);
        e
    };
    for bad_count in [1u64, 3] {
        let mut m = Vec::new();
        write_map_head(&mut m, bad_count);
        for k in 1..=bad_count {
            write_uint(&mut m, k);
            write_uint(&mut m, 1);
        }
        check_rejected(wrap_multi(m), AccountError::InvalidMapKey);
    }
    let mut multi_wrong_key = Vec::new();
    write_map_head(&mut multi_wrong_key, 2);
    write_uint(&mut multi_wrong_key, 1);
    write_uint(&mut multi_wrong_key, 1);
    write_uint(&mut multi_wrong_key, 3);
    write_uint(&mut multi_wrong_key, 1);
    check_rejected(wrap_multi(multi_wrong_key), AccountError::InvalidMapKey);

    check_rejected(
        wrap_multi(mk_multikey(1, &[])),
        AccountError::UnsupportedDescriptor,
    );
    let twenty_one: Vec<Vec<u8>> = (0..21).map(|_| key_a.clone()).collect();
    check_rejected(
        wrap_multi(mk_multikey(1, &twenty_one)),
        AccountError::UnsupportedDescriptor,
    );
    let priv_second = mk_eckey(306, None, Some(true), Some(&ec_02));
    check_rejected(
        wrap_multi(mk_multikey(1, &[key_a, priv_second])),
        AccountError::PrivateKey,
    );

    // Disallowed nested script tags: `sh(tr)`, `sh(wsh(wpkh))`, `wsh(wpkh)`, and unknown outer 499.
    for bad_tags in [
        &[400u64, 409][..],
        &[400, 401, 404][..],
        &[401, 404][..],
        &[499][..],
    ] {
        let mut e = Vec::new();
        for &t in bad_tags {
            write_tag(&mut e, t);
        }
        write_uint(&mut e, 0);
        check_rejected(e, AccountError::UnexpectedTag);
    }

    // Top-level `address` rejections: count 0, count 4, unknown key 4, non-Bitcoin coininfo.
    for bad_addr_count in [0u64, 4] {
        let mut e = Vec::new();
        write_tag(&mut e, 307);
        write_map_head(&mut e, bad_addr_count);
        for k in 1..=bad_addr_count {
            write_uint(&mut e, k);
            write_uint(&mut e, 0);
        }
        check_rejected(e, AccountError::InvalidMapKey);
    }
    let mut addr_unknown_key = Vec::new();
    write_tag(&mut addr_unknown_key, 307);
    write_map_head(&mut addr_unknown_key, 1);
    write_uint(&mut addr_unknown_key, 4);
    write_uint(&mut addr_unknown_key, 0);
    check_rejected(addr_unknown_key, AccountError::InvalidMapKey);

    let mut addr_eth = Vec::new();
    write_tag(&mut addr_eth, 307);
    write_map_head(&mut addr_eth, 1);
    write_uint(&mut addr_eth, 1);
    write_tag(&mut addr_eth, 305);
    write_map_head(&mut addr_eth, 1);
    write_uint(&mut addr_eth, 1);
    write_uint(&mut addr_eth, 60);
    check_rejected(addr_eth, AccountError::UnsupportedCoin);
}

#[test]
fn v2_descriptors_account_bundles_and_children_templates_enforce_strict_invariants() {
    let hd_84 = build_account_hdkey_cbor(84, 0, 0);
    let ec_02 = sec2_generator_compressed(0x02);

    let mk_v2_entry =
        |tagged: bool, src: Option<&str>, key_count: Option<usize>, note_len: usize| {
            let mut out = Vec::new();
            if tagged {
                write_tag(&mut out, 40308);
            }
            let map_len = u64::from(src.is_some())
                + u64::from(key_count.is_some())
                + if note_len > 0 { 2 } else { 0 };
            write_map_head(&mut out, map_len);
            if let Some(s) = src {
                write_uint(&mut out, 1);
                write_text(&mut out, s);
            }
            if let Some(kc) = key_count {
                write_uint(&mut out, 2);
                write_array_head(&mut out, kc as u64);
                for _ in 0..kc {
                    write_tag(&mut out, 40303);
                    out.extend_from_slice(&hd_84);
                }
            }
            if note_len > 0 {
                write_uint(&mut out, 3);
                write_text(&mut out, &"n".repeat(256));
                write_uint(&mut out, 4);
                write_text(&mut out, &"m".repeat(note_len));
            }
            out
        };

    // Valid 4-field v2 `output-descriptor` (with 256-byte name & note) succeeds; 257-byte note fails.
    let four_field_ok = mk_v2_entry(true, Some("wpkh(@0/<0;1>/*)#tjn2smvh"), Some(1), 256);
    assert!(decode_single_account(&ur::encode_single("output-descriptor", &four_field_ok)).is_ok());
    let four_field_over = mk_v2_entry(true, Some("wpkh(@0/<0;1>/*)#tjn2smvh"), Some(1), 257);
    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &four_field_over)),
        Err(AccountError::Size)
    );

    // Empty source, missing source, map count 0 / 5, unknown key 5, 0 keys, 2 keys on single-key,
    // missing keys on single-key, eckey on single-key, and malformed `#checksum` suffixes.
    assert_eq!(
        decode_single_account(&ur::encode_single(
            "output-descriptor",
            &mk_v2_entry(true, Some(""), Some(1), 0)
        )),
        Err(AccountError::Size)
    );
    assert_eq!(
        decode_single_account(&ur::encode_single(
            "output-descriptor",
            &mk_v2_entry(true, None, Some(1), 0)
        )),
        Err(AccountError::MissingField)
    );
    assert_eq!(
        decode_single_account(&ur::encode_single(
            "output-descriptor",
            &mk_v2_entry(true, None, None, 0)
        )),
        Err(AccountError::InvalidMapKey)
    );

    let mut five_keys_od = Vec::new();
    write_tag(&mut five_keys_od, 40308);
    write_map_head(&mut five_keys_od, 5);
    for k in 1..=5 {
        write_uint(&mut five_keys_od, k);
        write_uint(&mut five_keys_od, 0);
    }
    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &five_keys_od)),
        Err(AccountError::InvalidMapKey)
    );

    let mut unknown_key_od = Vec::new();
    write_tag(&mut unknown_key_od, 40308);
    write_map_head(&mut unknown_key_od, 1);
    write_uint(&mut unknown_key_od, 5);
    write_uint(&mut unknown_key_od, 0);
    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &unknown_key_od)),
        Err(AccountError::InvalidMapKey)
    );

    for bad_od in [
        mk_v2_entry(true, Some("wpkh(@0)"), Some(0), 0),
        mk_v2_entry(true, Some("wpkh(@0)"), Some(2), 0),
        mk_v2_entry(true, Some("wpkh(@0)"), None, 0),
        mk_v2_entry(true, Some("wpkh(@0/<0;1>/*)#tjn2smv"), Some(1), 0),
        mk_v2_entry(true, Some("wpkh(@0/<0;1>/*)#tjn2smvh0"), Some(1), 0),
        mk_v2_entry(true, Some("wpkh(@0/<0;1>/*)#tjn2smvh#extra"), Some(1), 0),
        mk_v2_entry(true, Some("wpkh(\u{dc})#00000000"), Some(1), 0),
    ] {
        assert_eq!(
            decode_single_account(&ur::encode_single("output-descriptor", &bad_od)),
            Err(AccountError::UnsupportedDescriptor)
        );
    }

    // Single-key template backed by `crypto-eckey` instead of `crypto-hdkey` is refused.
    let mut eckey_single_od = Vec::new();
    write_tag(&mut eckey_single_od, 40308);
    write_map_head(&mut eckey_single_od, 2);
    write_uint(&mut eckey_single_od, 1);
    write_text(&mut eckey_single_od, "wpkh(@0)");
    write_uint(&mut eckey_single_od, 2);
    write_array_head(&mut eckey_single_od, 1);
    write_tag(&mut eckey_single_od, 40306);
    write_map_head(&mut eckey_single_od, 1);
    write_uint(&mut eckey_single_od, 3);
    write_bytes(&mut eckey_single_od, &ec_02);
    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &eckey_single_od)),
        Err(AccountError::UnsupportedDescriptor)
    );

    // All 4 `@0` v2 templates (`wpkh(@0)`, `tr(@0)`, `sh(wpkh(@0))`, `pkh(@0)`) enroll, and
    // all 11 skipped v2 expression prefixes pass inside an `account-descriptor` bundle.
    for (purpose, tmpl, want_script) in [
        (44, "pkh(@0)", AccountScript::P2pkh),
        (49, "sh(wpkh(@0))", AccountScript::P2shP2wpkh),
        (84, "wpkh(@0)", AccountScript::P2wpkh),
        (86, "tr(@0)", AccountScript::P2tr),
    ] {
        let hd = build_account_hdkey_cbor(purpose, 0, 0);
        let mut od = Vec::new();
        write_tag(&mut od, 40308);
        write_map_head(&mut od, 2);
        write_uint(&mut od, 1);
        write_text(&mut od, tmpl);
        write_uint(&mut od, 2);
        write_array_head(&mut od, 1);
        write_tag(&mut od, 40303);
        od.extend_from_slice(&hd);
        let acc = decode_single_account(&ur::encode_single("output-descriptor", &od)).unwrap();
        assert_eq!(acc.descriptors[0].script, want_script);
    }

    let wrap_v2_bundle = |entries: &[Vec<u8>]| -> String {
        let mut acc = Vec::new();
        write_tag(&mut acc, 40311);
        write_map_head(&mut acc, 2);
        write_uint(&mut acc, 1);
        write_uint(&mut acc, 0x37b5_eed4);
        write_uint(&mut acc, 2);
        write_array_head(&mut acc, entries.len() as u64);
        for e in entries {
            acc.extend_from_slice(e);
        }
        ur::encode_single("account-descriptor", &acc)
    };

    for skipped_src in [
        "sh(cosigner(@0))",
        "sh(wsh(cosigner(@0)))",
        "wsh(cosigner(@0))",
        "wsh(multi(1,@0))",
        "wsh(sortedmulti(1,@0))",
        "sh(multi(1,@0))",
        "sh(sortedmulti(1,@0))",
        "sh(wsh(multi(1,@0)))",
        "sh(wsh(sortedmulti(1,@0)))",
        "pk(@0)",
        "combo(@0)",
    ] {
        let skipped = mk_v2_entry(true, Some(skipped_src), Some(1), 0);
        let acc =
            decode_single_account(&wrap_v2_bundle(&[four_field_ok.clone(), skipped])).unwrap();
        assert_eq!(acc.descriptors.len(), 1);
    }

    // `is_well_formed_skipped_v2_expr` rejects negative parenthesis depth (`pk(@0))()`),
    // unclosed outer depth (`pk((@0)`), trailing characters (`pk(@0)x`), and non-BIP380 bytes.
    for bad_skipped_src in ["pk(@0))()", "pk((@0)", "pk(@0)x", "pk(@0\u{dc})"] {
        let bad = mk_v2_entry(true, Some(bad_skipped_src), Some(1), 0);
        assert_eq!(
            decode_single_account(&wrap_v2_bundle(&[four_field_ok.clone(), bad])),
            Err(AccountError::UnsupportedDescriptor),
            "{bad_skipped_src}"
        );
    }

    // Inside `account-descriptor`, an untagged v2 entry is refused (`allow_untagged == false`).
    let untagged_in_bundle = mk_v2_entry(false, Some("pk(@0)"), Some(1), 0);
    assert_eq!(
        decode_single_account(&wrap_v2_bundle(&[
            four_field_ok.clone(),
            untagged_in_bundle
        ])),
        Err(AccountError::UnexpectedTag)
    );

    // Account bundle top-level checks: wrong outer tag, non-map CBOR, map count != 2,
    // missing key 1 (`{2: [...], 3: 0}`), empty descriptor array, missing `#6.308` on v1 entry,
    // and bundle with only skipped entries.
    assert_eq!(
        decode_single_account(&ur::encode_single(
            "crypto-account",
            &ur::decode_single(&wrap_v2_bundle(core::slice::from_ref(&four_field_ok)))
                .unwrap()
                .cbor
        )),
        Err(AccountError::UnexpectedTag)
    );
    let mut v1_tag_on_v2 = Vec::new();
    write_tag(&mut v1_tag_on_v2, 311);
    write_map_head(&mut v1_tag_on_v2, 0);
    assert_eq!(
        decode_single_account(&ur::encode_single("account-descriptor", &v1_tag_on_v2)),
        Err(AccountError::UnexpectedTag)
    );

    let mut non_map_acc = Vec::new();
    write_array_head(&mut non_map_acc, 0);
    assert_eq!(
        decode_single_account(&ur::encode_single("crypto-account", &non_map_acc)),
        Err(AccountError::Cbor(CborError::UnexpectedType))
    );

    let mut one_key_acc = Vec::new();
    write_map_head(&mut one_key_acc, 1);
    write_uint(&mut one_key_acc, 1);
    write_uint(&mut one_key_acc, 0x37b5_eed4);
    assert_eq!(
        decode_single_account(&ur::encode_single("crypto-account", &one_key_acc)),
        Err(AccountError::InvalidMapKey)
    );

    let mut missing_fp_acc = Vec::new();
    write_map_head(&mut missing_fp_acc, 2);
    write_uint(&mut missing_fp_acc, 2);
    write_array_head(&mut missing_fp_acc, 1);
    missing_fp_acc.extend_from_slice(&four_field_ok);
    write_uint(&mut missing_fp_acc, 3);
    write_uint(&mut missing_fp_acc, 0);
    assert_eq!(
        decode_single_account(&ur::encode_single("account-descriptor", &missing_fp_acc)),
        Err(AccountError::MissingMasterFingerprint)
    );

    assert_eq!(
        decode_single_account(&wrap_v2_bundle(&[])),
        Err(AccountError::UnsupportedDescriptor)
    );
    assert_eq!(
        decode_single_account(&wrap_v2_bundle(&[mk_v2_entry(
            true,
            Some("pk(@0)"),
            Some(1),
            0
        )])),
        Err(AccountError::UnsupportedDescriptor)
    );

    // SeedSigner leaves out the tag 308 that BCR-2020-015 puts around each
    // output. Both forms give the same account; a repeated tag is refused.
    let v1_account = |tags_308: usize| {
        let mut b = Vec::new();
        write_map_head(&mut b, 2);
        write_uint(&mut b, 1);
        write_uint(&mut b, 0x37b5_eed4);
        write_uint(&mut b, 2);
        write_array_head(&mut b, 1);
        for _ in 0..tags_308 {
            write_tag(&mut b, 308);
        }
        write_tag(&mut b, 404);
        write_tag(&mut b, 303);
        b.extend_from_slice(&hd_84);
        decode_single_account(&ur::encode_single("crypto-account", &b))
    };
    let tagged = v1_account(1).expect("BCR-2020-015 form");
    assert_eq!(tagged.descriptors[0].script, AccountScript::P2wpkh);
    assert_eq!(v1_account(0), Ok(tagged));
    assert_eq!(v1_account(2), Err(AccountError::UnexpectedTag));

    // Every single-field deviation from `[0,1]/*` or `<0;1>/*` in `hdkey.children` is refused.
    let pubkey = sec2_generator_compressed(0x02);
    let cc = sample_chain_code();
    let check_children_rejected = |items_cbor: Vec<u8>, item_len: u64| {
        let mut hd = Vec::new();
        write_map_head(&mut hd, 5);
        write_uint(&mut hd, 3);
        write_bytes(&mut hd, &pubkey);
        write_uint(&mut hd, 4);
        write_bytes(&mut hd, &cc);
        write_uint(&mut hd, 6);
        write_tag(&mut hd, 304);
        write_map_head(&mut hd, 2);
        write_uint(&mut hd, 1);
        write_array_head(&mut hd, 6);
        write_uint(&mut hd, 84);
        write_bool(&mut hd, true);
        write_uint(&mut hd, 0);
        write_bool(&mut hd, true);
        write_uint(&mut hd, 0);
        write_bool(&mut hd, true);
        write_uint(&mut hd, 2);
        write_uint(&mut hd, 0x37b5_eed4);
        write_uint(&mut hd, 7);
        write_tag(&mut hd, 304);
        write_map_head(&mut hd, 1);
        write_uint(&mut hd, 1);
        write_array_head(&mut hd, item_len);
        hd.extend_from_slice(&items_cbor);
        write_uint(&mut hd, 8);
        write_uint(&mut hd, 0x0d5d_e1d7);
        assert_eq!(
            decode_single_account(&ur::encode_single("hdkey", &hd)),
            Err(AccountError::InvalidPath)
        );
    };

    // `[0,2]/*`, `[1,2]/*`, `[0,1]'/*`, and `[0,1]/*'`.
    for (lo, hi, r_hard, w_hard) in [
        (0u64, 2u64, false, false),
        (1, 2, false, false),
        (0, 1, true, false),
        (0, 1, false, true),
    ] {
        let mut c = Vec::new();
        write_array_head(&mut c, 2);
        write_uint(&mut c, lo);
        write_uint(&mut c, hi);
        write_bool(&mut c, r_hard);
        write_array_head(&mut c, 0);
        write_bool(&mut c, w_hard);
        check_children_rejected(c, 4);
    }

    // `<1;0>/*`, `<0';1>/*`, `<0;1'>/*`, and `<0;1>/*'`.
    for (ext, ext_h, int, int_h, w_hard) in [
        (1u64, false, 0u64, false, false),
        (0, true, 1, false, false),
        (0, false, 1, true, false),
        (0, false, 1, false, true),
    ] {
        let mut c = Vec::new();
        write_array_head(&mut c, 4);
        write_uint(&mut c, ext);
        write_bool(&mut c, ext_h);
        write_uint(&mut c, int);
        write_bool(&mut c, int_h);
        write_array_head(&mut c, 0);
        write_bool(&mut c, w_hard);
        check_children_rejected(c, 3);
    }

    // 3-step `<0;1>/*/*`.
    let mut three_step_children = Vec::new();
    write_array_head(&mut three_step_children, 4);
    write_uint(&mut three_step_children, 0);
    write_bool(&mut three_step_children, false);
    write_uint(&mut three_step_children, 1);
    write_bool(&mut three_step_children, false);
    write_array_head(&mut three_step_children, 0);
    write_bool(&mut three_step_children, false);
    write_array_head(&mut three_step_children, 0);
    write_bool(&mut three_step_children, false);
    check_children_rejected(three_step_children, 5);

    // Also verify `decode_single_hdkey` rejects malformed UR framing cleanly.
    assert_eq!(
        decode_single_hdkey("not-a-ur"),
        Err(AccountError::Ur(UrError::Syntax))
    );
}

/// SLIP 132 registers `zpub`/`vpub` for P2WPKH and `ypub`/`upub` for P2WPKH in
/// P2SH; `xpub`/`tpub` leave the type to the path (BIP 44, 49, 84, 86).
#[test]
fn a_bare_key_needs_its_path_and_prefix_to_agree() {
    use AccountScript::{P2pkh, P2shP2wpkh, P2tr, P2wpkh};
    let read = |purpose: u32, prefix: &str| {
        aegis_qr::account::bare_key_script(&format!("[73c5da0a/{purpose}'/0'/0']{prefix}6rest"))
    };
    for p in ["xpub", "tpub"] {
        assert_eq!(read(44, p), Some(P2pkh), "{p}");
        assert_eq!(read(49, p), Some(P2shP2wpkh), "{p}");
        assert_eq!(read(84, p), Some(P2wpkh), "{p}");
        assert_eq!(read(86, p), Some(P2tr), "{p}");
        assert_eq!(read(48, p), None, "{p}");
    }
    for (prefixes, own, script) in [(["zpub", "vpub"], 84, P2wpkh), (["ypub", "upub"], 49, P2shP2wpkh)] {
        for p in prefixes {
            for purpose in [44, 49, 84, 86] {
                assert_eq!(read(purpose, p), (purpose == own).then_some(script), "{purpose} {p}");
            }
        }
    }
    // Multisig prefixes, private keys, a cut key and a character across the cut.
    for p in ["Zpub", "Ypub", "Vpub", "Upub", "xprv", "zprv", "xp", "xpü"] {
        assert_eq!(read(84, p), None, "{p}");
    }
}
