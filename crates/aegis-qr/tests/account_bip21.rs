//! Official Blockchain Commons (`BCR-2020-007`, `BCR-2020-010`, `BCR-2020-015`,
//! `BCR-2023-019`) and `BIP 21` test vectors, plus boundary and adversarial
//! refusals for account enrollment (§4.1) and payment-request scanning (§5.2).

use aegis_qr::account::{
    decode_single_account, decode_single_hdkey, AccountError, AccountProgress, AccountScanner,
    AccountScript, CoinNetwork, HdKey,
};
use aegis_qr::bip21::{is_bip21, parse_bip21, parse_btc_amount, Bip21, Bip21Error, MAX_BIP21_LEN, MAX_MONEY_SATS};
use aegis_qr::cbor::{
    self, CborError, write_array_head, write_bool, write_bytes, write_map_head, write_tag,
    write_text, write_uint,
};
use aegis_qr::text::hex_decode;
use aegis_qr::ur::{self, UrEncoder, UrError};
use aegis_qr::{ScanError, Scanner};

/// BCR-2020-007 Example/Test Vector 1: BIP32 master private key (`xprv9s21Zr...`).
const BCR_2020_007_MASTER_XPRV_UR: &str =
    "ur:hdkey/otadykaxhdclaevswfdmjpfswpwkahcywspsmndwmusoskprbbehetchsnpfcybbmwrhchspfxjeecaahdcxltfszmlyrtdlgmhfcnzcctvwcmkbpsftgonbgauefsehgrqzdmvodizmweemtlaybakiylat";

/// BCR-2020-007 Example/Test Vector 2: derived testnet public key at `m/44'/1'/1'/0/1`.
const BCR_2020_007_DERIVED_TPUB_UR: &str =
    "ur:hdkey/onaxhdclaojlvoechgferkdpqdiabdrflawshlhdmdcemtfnlrctghchbdolvwsednvdztbgolaahdcxtottgostdkhfdahdlykkecbbweskrymwflvdylgerkloswtbrpfdbsticmwylklpahtantjsoyaoadamtantjooyadlecsdwykadykadykaewkadwkaycywlcscewfjnkpvllt";
const BCR_2020_007_EXPECTED_TPUB: &str =
    "tpubDHW3GtnVrTatx38EcygoSf9UhUd9Dx1rht7FAL8unrMo8r2NWhJuYNqDFS7cZFVbDaxJkV94MLZAr86XFPsAPYcoHWJ7sWYsrmHDw5sKQ2K";

/// BCR-2020-010 Example/Test Vector 5: 1-of-2 P2WSH multisig output descriptor.
const BCR_2020_010_MULTISIG_UR: &str =
    "ur:crypto-output/taadmetaadmtoeadadaolftaaddloxaxhdclaxsbsgptsolkltkndsmskiaelfhhmdimcnmnlgutzotecpsfveylgrbdhptbpsveosaahdcxhnganelacwldjnlschnyfxjyplrllfdrplpswdnbuyctlpwyfmmhgsgtwsrymtldamtaaddyoeadlaaxaeattaaddyoyadlnadwkaewklawktaaddloxaxhdclaoztnnhtwtpslgndfnwpzedrlomnclchrdfsayntlplplojznslfjejecpptlgbgwdaahdcxwtmhnyzmpkkbvdpyvwutglbeahmktyuogusnjonththhdwpsfzvdfpdlcndlkensamtaaddyoeadlfaewkaocyrycmrnvwattaaddyoyadlnaewkaewklawktdbsfttn";

/// BCR-2020-015 official `ur:crypto-account` vector (7 descriptors, BIP39 seed
/// `shield group erode awake lock sausage cash glare wave crew flame glove`).
const BCR_2020_015_CRYPTO_ACCOUNT_UR: &str =
    "ur:crypto-account/oeadcyemrewytyaolttaadeetaadmutaaddloxaxhdclaxwmfmdeiamecsdsemgtvsjzcncygrkowtrontzschgezokstswkkscfmklrtauteyaahdcxiehfonurdppfyntapejpproypegrdawkgmaewejlsfdtsrfybdehcaflmtrlbdhpamtaaddyoeadlncsdwykaeykaeykaocyemrewytyaycynlytsnyltaadeetaadmhtaadmwtaaddloxaxhdclaostvelfemdyynwydwyaievosrgmambklovabdgypdglldvespsthysadamhpmjeinaahdcxntdllnaaeykoytdacygegwhgjsiyonpywmcmrpwphsvodsrerozsbyaxluzcoxdpamtaaddyoeadlncsehykaeykaeykaocyemrewytyaycypdbskeuytaadeetaadmwtaaddloxaxhdclaxzcfxeegdrpmogrgwkbzctlttweadkiengrwlhtprremouoluutqdpfbncedkynfhaahdcxjpwevdeogthttkmeswzcolcpsaahcfnshkhtehytclmnteatmoteadtlwynnftloamtaaddyoeadlncsghykaeykaeykaocyemrewytyaycybthlvytstaadeetaadmhtaadnytaaddloxaxhdclaxhhsnhdrpftdwuocntilydibehnecmovdfekpjkclcslasbhkpawsaddmcmmnahnyaahdcxlotedtndfymyltclhlmtpfsadscnhtztaolbnnkistaedegwfmmedreetnwmcycnamtaaddyoeadlfcsdpykaocyemrewytyaycyemrewytytaadeetaadmhtaadmetaadnytaaddloxaxhdclaxdwkswmztpytnswtsecnblfbayajkdldeclqzzolrsnhljedsgminetytbnahatbyaahdcxkkguwsvyimjkvwteytwztyswvendtpmncpasfrrylprnhtkblndrgrmkoyjtbkrpamtaaddyoeadlocsdyykaeykaeykadykaocyemrewytyaycyhkrpnddrtaadeetaadmetaadnytaaddloxaxhdclaohnhffmvsbndslrfgclpfjejyatbdpebacnzokotofxntaoemvskpaowmryfnotfgaahdcxdlnbvecentssfsssgylnhkrstoytecrdlyadrekirfaybglahltalsrfcaeerobwamtaaddyoeadlocsdyykaeykaeykaoykaocyemrewytyaycyhkrpnddrtaadeetaadnltaaddloxaxhdclaorkrhkeytwsoykorletwstbwycagtbsotmeptjkesgwrfcmveskvdmngujzttgtdpaahdcxgrfgmuvyylmwcxjtttechplslgoegagaptdniatidmhdmebdwfryfsnsdkcplyvaamtaaddyoeadlncshfykaeykaeykaocyemrewytyaycytostatbngmdavolk";

/// BCR-2023-019 official `ur:account-descriptor` v2 vector for the same seed.
const BCR_2023_019_ACCOUNT_DESCRIPTOR_UR: &str =
    "ur:account-descriptor/oeadcyemrewytyaolttantjyoeadiojojeisdefzdydtaolytantjloxaxhdclaxwmfmdeiamecsdsemgtvsjzcncygrkowtrontzschgezokstswkkscfmklrtauteyaahdcxiehfonurdppfyntapejpproypegrdawkgmaewejlsfdtsrfybdehcaflmtrlbdhpamtantjooeadlncsdwykaeykaeykaocyemrewytyaycynlytsnyltantjyoeadjzjkisdektjojeisdefzdydtdtaolytantjloxaxhdclaostvelfemdyynwydwyaievosrgmambklovabdgypdglldvespsthysadamhpmjeinaahdcxntdllnaaeykoytdacygegwhgjsiyonpywmcmrpwphsvodsrerozsbyaxluzcoxdpamtantjooeadlncsehykaeykaeykaocyemrewytyaycypdbskeuytantjyoeadisktjojeisdefzdydtaolytantjloxaxhdclaxzcfxeegdrpmogrgwkbzctlttweadkiengrwlhtprremouoluutqdpfbncedkynfhaahdcxjpwevdeogthttkmeswzcolcpsaahcfnshkhtehytclmnteatmoteadtlwynnftloamtantjooeadlncsghykaeykaeykaocyemrewytyaycybthlvytstantjyoeadjojkisdeiajljkiniojtihjpdefzdydtdtaolytantjloxaxhdclaxhhsnhdrpftdwuocntilydibehnecmovdfekpjkclcslasbhkpawsaddmcmmnahnyaahdcxlotedtndfymyltclhlmtpfsadscnhtztaolbnnkistaedegwfmmedreetnwmcycnamtantjooeadlfcsdpykaocyemrewytyaycyemrewytytantjyoeadkpjkisdektjkisdeiajljkiniojtihjpdefzdydtdtdtaolytantjloxaxhdclaxdwkswmztpytnswtsecnblfbayajkdldeclqzzolrsnhljedsgminetytbnahatbyaahdcxkkguwsvyimjkvwteytwztyswvendtpmncpasfrrylprnhtkblndrgrmkoyjtbkrpamtantjooeadlocsdyykaeykaeykadykaocyemrewytyaycyhkrpnddrtantjyoeadjsktjkisdeiajljkiniojtihjpdefzdydtdtaolytantjloxaxhdclaohnhffmvsbndslrfgclpfjejyatbdpebacnzokotofxntaoemvskpaowmryfnotfgaahdcxdlnbvecentssfsssgylnhkrstoytecrdlyadrekirfaybglahltalsrfcaeerobwamtantjooeadlocsdyykaeykaeykaoykaocyemrewytyaycyhkrpnddrtantjyoeadiyjyjpdefzdydtaolytantjloxaxhdclaorkrhkeytwsoykorletwstbwycagtbsotmeptjkesgwrfcmveskvdmngujzttgtdpaahdcxgrfgmuvyylmwcxjtttechplslgoegagaptdniatidmhdmebdwfryfsnsdkcplyvaamtantjooeadlncshfykaeykaeykaocyemrewytyaycytostatbnyadleoeh";

const EXPECTED_SINGLE_KEY_DESCRIPTORS: [&str; 4] = [
    "pkh([37b5eed4/44'/0'/0']xpub6CnQkivUEH9bSbWVWfDLCtigKKgnSWGaVSRyCbN2QNBJzuvHT1vUQpgSpY1NiVvoeNEuVwk748Cn9G3NtbQB1aGGsEL7aYEnjVWgjj9tefu)",
    "sh(wpkh([37b5eed4/49'/0'/0']xpub6CtR1iF4dZPkEyXDwVf3HE74tSwXNMcHtBzX4gwz2UnPhJ54Jz5unHx2syYCCDkvVUmsmoYTmcaHXe1wJppvct4GMMaN5XAbRk7yGScRSte))",
    "wpkh([37b5eed4/84'/0'/0']xpub6BkU445MSEBXbPjD3g2c2ch6mn8yy1SXXQUM7EwjgYiq6Wt1NDwDZ45npqWcV8uQC5oi2gHuVukoCoZZyT4HKq8EpotPMqGqxdZRuapCQ23)",
    "tr([37b5eed4/86'/0'/0']xpub6DAvL2L5bgGSpDygSQUDpjwE47saoMk2rSRtYhN7Dma7HvnFLTXNrcSC1AmEN8G2SCD958bUwgc6Bew4sAFa2kqYynF8Rmu6P5jMt2FDPtm)",
];

#[test]
fn bcr_2020_007_hdkey_vectors() {
    // Vector 1: master private key MUST be rejected (Aegis §2 never holds private keys).
    assert_eq!(
        decode_single_hdkey(BCR_2020_007_MASTER_XPRV_UR),
        Err(AccountError::PrivateKey)
    );
    assert_eq!(
        decode_single_account(BCR_2020_007_MASTER_XPRV_UR),
        Err(AccountError::PrivateKey)
    );

    // Vector 2: testnet derived public key at m/44'/1'/1'/0/1 reproduces the exact published tpub.
    let hd = decode_single_hdkey(BCR_2020_007_DERIVED_TPUB_UR).expect("valid public hdkey");
    assert_eq!(hd.network, CoinNetwork::Testnet);
    assert_eq!(hd.to_xpub().unwrap(), BCR_2020_007_EXPECTED_TPUB);

    // Because m/44'/1'/1'/0/1 is a leaf address key (contains unhardened 0/1 steps and no master
    // source-fingerprint), §4.1 account-level enrollment refuses it even though HdKey parses it.
    assert_eq!(
        decode_single_account(BCR_2020_007_DERIVED_TPUB_UR),
        Err(AccountError::MissingMasterFingerprint)
    );
}

#[test]
fn bcr_2020_015_crypto_account_and_bcr_2023_019_account_descriptor_vectors() {
    for raw_ur in [BCR_2020_015_CRYPTO_ACCOUNT_UR, BCR_2023_019_ACCOUNT_DESCRIPTOR_UR] {
        let acc = decode_single_account(raw_ur).expect("official account vector");
        assert_eq!(acc.master_fingerprint, [0x37, 0xb5, 0xee, 0xd4]);
        let got: Vec<String> = acc
            .descriptors
            .iter()
            .map(|d| d.to_descriptor_string())
            .collect();
        assert_eq!(got, EXPECTED_SINGLE_KEY_DESCRIPTORS);

        let wpkh = acc.descriptor(AccountScript::P2wpkh).expect("BIP84");
        assert_eq!(wpkh.network, CoinNetwork::Mainnet);
        assert_eq!(wpkh.account_path, vec![84 | 0x8000_0000, 0x8000_0000, 0x8000_0000]);

        let tr = acc.descriptor(AccountScript::P2tr).expect("BIP86");
        assert_eq!(tr.network, CoinNetwork::Mainnet);
        assert_eq!(tr.account_path, vec![86 | 0x8000_0000, 0x8000_0000, 0x8000_0000]);
    }
}

#[test]
fn account_scanner_handles_multipart_fountain_and_isolates_from_payment_scanner() {
    // Payment Scanner continues to refuse account-enrollment QRs on the first frame.
    let mut pay_scanner = Scanner::new();
    assert_eq!(
        pay_scanner.receive(BCR_2020_015_CRYPTO_ACCOUNT_UR),
        Err(ScanError::Ur(UrError::UnsupportedType))
    );

    // AccountScanner refuses PSBT QRs on the first frame.
    let psbt_ur = ur::encode_single("crypto-psbt", &cbor::encode_bytes(b"psbt\xff\x00"));
    let mut acc_scanner = AccountScanner::new();
    assert_eq!(
        acc_scanner.receive(&psbt_ur),
        Err(AccountError::UnsupportedUrType)
    );

    // Multipart fountain scan of the 776-byte BCR-2020-015 CBOR payload with out-of-order / dropped frames.
    let single = ur::decode_single(BCR_2020_015_CRYPTO_ACCOUNT_UR).unwrap();
    let mut enc = UrEncoder::new("crypto-account", &single.cbor, 90).unwrap();
    assert!(!enc.is_single_part());
    let frames: Vec<String> = (0..enc.seq_len() + 6).map(|_| enc.next_part_qr()).collect();

    let mut scanner = AccountScanner::new();
    let mut completed = None;
    // Drop frame 0 and feed mixed + direct frames in reverse order so fountain reduction runs.
    for f in frames[1..].iter().rev() {
        if let AccountProgress::Complete(acc) = scanner.receive(f).unwrap() {
            completed = Some(acc);
            break;
        }
    }
    let acc = completed.expect("multipart crypto-account converged");
    assert_eq!(acc.master_fingerprint, [0x37, 0xb5, 0xee, 0xd4]);
    assert_eq!(
        acc.descriptor(AccountScript::P2wpkh)
            .unwrap()
            .to_descriptor_string(),
        EXPECTED_SINGLE_KEY_DESCRIPTORS[2]
    );
}

#[test]
fn single_descriptor_and_hdkey_enrollment_round_trips() {
    // Build a valid BIP86 testnet account `crypto-hdkey` with explicit SLIP-44 coin_type = 1,
    // `children: <0;1>/*` (child-pair-component + wildcard), and optional name/note metadata.
    let key_bytes =
        hex_decode("02bbb97cf9efa176b738efd6ee1d4d0fa391a973394fbc16e4c5e78e536cd14d2d").unwrap();
    let chain_code =
        hex_decode("4b4693e1f794206ed1355b838da24949a92b63d02e58910bf3bd3d9c242281e6").unwrap();

    let mut hd = Vec::new();
    write_map_head(&mut hd, 7);
    write_uint(&mut hd, 3);
    write_bytes(&mut hd, &key_bytes);
    write_uint(&mut hd, 4);
    write_bytes(&mut hd, &chain_code);
    // 5: use-info 40305({ 1: 1 (SLIP-44 testnet), 2: 1 })
    write_uint(&mut hd, 5);
    write_tag(&mut hd, 40305);
    write_map_head(&mut hd, 2);
    write_uint(&mut hd, 1);
    write_uint(&mut hd, 1);
    write_uint(&mut hd, 2);
    write_uint(&mut hd, 1);
    // 6: origin 40304({ 1: [86, true, 1, true, 0, true], 2: 0x37b5eed4, 3: 3 })
    write_uint(&mut hd, 6);
    write_tag(&mut hd, 40304);
    write_map_head(&mut hd, 3);
    write_uint(&mut hd, 1);
    write_array_head(&mut hd, 6);
    write_uint(&mut hd, 86);
    write_bool(&mut hd, true);
    write_uint(&mut hd, 1);
    write_bool(&mut hd, true);
    write_uint(&mut hd, 0);
    write_bool(&mut hd, true);
    write_uint(&mut hd, 2);
    write_uint(&mut hd, 0x37b5_eed4);
    write_uint(&mut hd, 3);
    write_uint(&mut hd, 3);
    // 7: children 40304({ 1: [[0, false, 1, false], [], false] }) -> <0;1>/*
    write_uint(&mut hd, 7);
    write_tag(&mut hd, 40304);
    write_map_head(&mut hd, 1);
    write_uint(&mut hd, 1);
    write_array_head(&mut hd, 3);
    write_array_head(&mut hd, 4);
    write_uint(&mut hd, 0);
    write_bool(&mut hd, false);
    write_uint(&mut hd, 1);
    write_bool(&mut hd, false);
    write_array_head(&mut hd, 0);
    write_bool(&mut hd, false);
    // 8: parent-fingerprint
    write_uint(&mut hd, 8);
    write_uint(&mut hd, 0xcec7_070c);
    // 9: name
    write_uint(&mut hd, 9);
    write_text(&mut hd, "Taproot Testnet");

    let ur_hd = ur::encode_single("crypto-hdkey", &hd);
    let acc = decode_single_account(&ur_hd).expect("valid crypto-hdkey account");
    let d = &acc.descriptors[0];
    assert_eq!(d.script, AccountScript::P2tr);
    assert_eq!(d.network, CoinNetwork::Testnet);
    assert!(d.xpub.starts_with("tpub"));
    assert!(d.to_descriptor_string().starts_with("tr([37b5eed4/86'/1'/0']tpub"));

    // Wrap the same key (which already carries `children = <0;1>/*`) in a v2
    // `ur:output-descriptor` `"tr(@0)#2zpxc4y8"` with its exact BIP 380 checksum.
    let mut od = Vec::new();
    write_tag(&mut od, 40308);
    write_map_head(&mut od, 2);
    write_uint(&mut od, 1);
    write_text(&mut od, "tr(@0)#2zpxc4y8");
    write_uint(&mut od, 2);
    write_array_head(&mut od, 1);
    write_tag(&mut od, 40303);
    od.extend_from_slice(&hd);
    let ur_od = ur::encode_single("output-descriptor", &od);
    let acc2 = decode_single_account(&ur_od).expect("valid v2 output-descriptor");
    assert_eq!(acc2.descriptors, acc.descriptors);
}

#[test]
fn account_enrollment_refuses_adversarial_and_conflicting_inputs() {
    // 1. Multisig-only crypto-output is refused.
    assert_eq!(
        decode_single_account(BCR_2020_010_MULTISIG_UR),
        Err(AccountError::UnsupportedDescriptor)
    );

    let key_bytes =
        hex_decode("03fd433450b6924b4f7efdd5d1ed017d364be95ab2b592dc8bddb3b00c1c24f63f").unwrap();
    let chain_code =
        hex_decode("72ede7334d5acf91c6fda622c205199c595a31f9218ed30792d301d5ee9e3a88").unwrap();

    // Helper to build a minimal valid v1 `crypto-account` with customizable top fp, inner fp,
    // use-info, and script tag.
    let build_account = |top_fp: u32,
                         inner_fp: Option<u32>,
                         coin_info: Option<(u32, u64)>,
                         purpose: u32,
                         coin_step: u32,
                         script_tag: u64,
                         is_priv: bool|
     -> String {
        let mut out = Vec::new();
        write_map_head(&mut out, 2);
        write_uint(&mut out, 1);
        write_uint(&mut out, top_fp as u64);
        write_uint(&mut out, 2);
        write_array_head(&mut out, 1);
        write_tag(&mut out, 308);
        write_tag(&mut out, script_tag);
        write_tag(&mut out, 303);

        let mut fields = 4u64;
        if is_priv {
            fields += 1;
        }
        if coin_info.is_some() {
            fields += 1;
        }
        write_map_head(&mut out, fields);
        if is_priv {
            write_uint(&mut out, 2);
            write_bool(&mut out, true);
        }
        write_uint(&mut out, 3);
        write_bytes(&mut out, &key_bytes);
        write_uint(&mut out, 4);
        write_bytes(&mut out, &chain_code);
        if let Some((ct, net)) = coin_info {
            write_uint(&mut out, 5);
            write_tag(&mut out, 305);
            write_map_head(&mut out, 2);
            write_uint(&mut out, 1);
            write_uint(&mut out, ct as u64);
            write_uint(&mut out, 2);
            write_uint(&mut out, net);
        }
        write_uint(&mut out, 6);
        write_tag(&mut out, 304);
        write_map_head(&mut out, if inner_fp.is_some() { 2 } else { 1 });
        write_uint(&mut out, 1);
        write_array_head(&mut out, 6);
        write_uint(&mut out, purpose as u64);
        write_bool(&mut out, true);
        write_uint(&mut out, coin_step as u64);
        write_bool(&mut out, true);
        write_uint(&mut out, 0);
        write_bool(&mut out, true);
        if let Some(fp) = inner_fp {
            write_uint(&mut out, 2);
            write_uint(&mut out, fp as u64);
        }
        write_uint(&mut out, 8);
        write_uint(&mut out, 0x0d5d_e1d7);
        ur::encode_single("crypto-account", &out)
    };

    // Baseline valid control.
    let ok = build_account(0x37b5_eed4, Some(0x37b5_eed4), None, 84, 0, 404, false);
    assert!(decode_single_account(&ok).is_ok());

    // Inner fingerprint omitted -> falls back to top-level master fingerprint per BCR-2020-015.
    let inherited = build_account(0x37b5_eed4, None, None, 84, 0, 404, false);
    assert_eq!(
        decode_single_account(&inherited).unwrap().master_fingerprint,
        [0x37, 0xb5, 0xee, 0xd4]
    );

    // L-261216-b35j: top-level master fingerprint disagrees with inner source-fingerprint -> REJECT.
    let mismatch_fp = build_account(0x37b5_eed4, Some(0xdead_beef), None, 84, 0, 404, false);
    assert_eq!(
        decode_single_account(&mismatch_fp),
        Err(AccountError::FingerprintMismatch)
    );

    // Zero master fingerprint -> REJECT.
    let zero_fp = build_account(0, None, None, 84, 0, 404, false);
    assert_eq!(
        decode_single_account(&zero_fp),
        Err(AccountError::MissingMasterFingerprint)
    );

    // Private key flag -> REJECT.
    let priv_key = build_account(0x37b5_eed4, Some(0x37b5_eed4), None, 84, 0, 404, true);
    assert_eq!(
        decode_single_account(&priv_key),
        Err(AccountError::PrivateKey)
    );

    // Non-Bitcoin SLIP-44 coin type (Ethereum = 60) -> REJECT.
    let eth = build_account(0x37b5_eed4, Some(0x37b5_eed4), Some((60, 0)), 84, 0, 404, false);
    assert_eq!(
        decode_single_account(&eth),
        Err(AccountError::UnsupportedCoin)
    );

    // L-261216-b35j: use-info says mainnet (0, 0) while path says testnet (84'/1'/0') -> REJECT.
    let net_conflict =
        build_account(0x37b5_eed4, Some(0x37b5_eed4), Some((0, 0)), 84, 1, 404, false);
    assert_eq!(
        decode_single_account(&net_conflict),
        Err(AccountError::NetworkMismatch)
    );

    // Purpose mismatch: BIP86 path wrapped in `wpkh` (tag 404) -> REJECT.
    let purpose_conflict = build_account(0x37b5_eed4, Some(0x37b5_eed4), None, 86, 0, 404, false);
    assert_eq!(
        decode_single_account(&purpose_conflict),
        Err(AccountError::UnsupportedDescriptor)
    );

    // Out-of-order dCBOR map keys (key 4 before key 3) -> REJECT.
    let mut non_dcbor = Vec::new();
    write_map_head(&mut non_dcbor, 2);
    write_uint(&mut non_dcbor, 4);
    write_bytes(&mut non_dcbor, &chain_code);
    write_uint(&mut non_dcbor, 3);
    write_bytes(&mut non_dcbor, &key_bytes);
    assert_eq!(
        HdKey::from_cbor(&non_dcbor),
        Err(AccountError::InvalidMapKey)
    );

    // Trailing CBOR byte -> REJECT.
    let mut trailing = ur::decode_single(&ok).unwrap().cbor;
    trailing.push(0x00);
    let trailing_ur = ur::encode_single("crypto-account", &trailing);
    assert_eq!(
        decode_single_account(&trailing_ur),
        Err(AccountError::Cbor(CborError::TrailingData))
    );
}

#[test]
fn bip21_official_examples_and_case_rules() {
    // Examples directly from BIP 21 Appendix.
    let p1 = parse_bip21("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W").unwrap();
    assert_eq!(
        p1,
        Bip21 {
            address: "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W".into(),
            amount_sats: None,
            label: None,
            message: None,
        }
    );

    let p2 = parse_bip21("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?label=Luke-Jr").unwrap();
    assert_eq!(p2.label.as_deref(), Some("Luke-Jr"));
    assert_eq!(p2.amount_sats, None);

    let p3 =
        parse_bip21("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=20.3&label=Luke-Jr")
            .unwrap();
    assert_eq!(p3.amount_sats, Some(2_030_000_000));
    assert_eq!(p3.label.as_deref(), Some("Luke-Jr"));

    let p4 = parse_bip21(
        "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=50&label=Luke-Jr&message=Donation%20for%20project%20xyz",
    )
    .unwrap();
    assert_eq!(p4.amount_sats, Some(5_000_000_000));
    assert_eq!(p4.message.as_deref(), Some("Donation for project xyz"));

    // Unknown required `req-*` variable MUST fail closed.
    assert_eq!(
        parse_bip21(
            "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?req-somethingyoudontunderstand=50&req-somethingelseyoudontget=999"
        ),
        Err(Bip21Error::UnsupportedRequiredParam)
    );
    assert_eq!(
        parse_bip21("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?REQ-future"),
        Err(Bip21Error::UnsupportedRequiredParam)
    );

    // Unknown optional variables are ignored once validated for percent-encoding.
    let p5 = parse_bip21(
        "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?somethingyoudontunderstand=50&flagonly",
    )
    .unwrap();
    assert_eq!(p5.address, "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W");

    // Case-insensitive scheme (QR alphanumeric mode emits `BITCOIN:BC1...`), preserving address case.
    assert!(is_bip21("  BITCOIN:BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4?amount=0.001 "));
    let upper =
        parse_bip21("BITCOIN:BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4?amount=0.001").unwrap();
    assert_eq!(
        upper.address,
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"
    );
    assert_eq!(upper.amount_sats, Some(100_000));
}

#[test]
fn bip21_amount_boundaries_and_adversarial_uris() {
    // L-261216-9he4: n-1, n, n+1 around 1 sat, 8 decimals, MAX_MONEY, and u64::MAX.
    assert_eq!(parse_btc_amount("0"), Err(Bip21Error::ZeroAmount));
    assert_eq!(parse_btc_amount("0.00000000"), Err(Bip21Error::ZeroAmount));
    assert_eq!(parse_btc_amount("0.00000001"), Ok(1));
    assert_eq!(parse_btc_amount(".5"), Ok(50_000_000));
    assert_eq!(parse_btc_amount("50."), Ok(5_000_000_000));
    assert_eq!(
        parse_btc_amount("0.000000001"),
        Err(Bip21Error::InvalidAmount),
        "9 decimals"
    );
    assert_eq!(
        parse_btc_amount("20999999.99999999"),
        Ok(MAX_MONEY_SATS - 1)
    );
    assert_eq!(parse_btc_amount("21000000"), Ok(MAX_MONEY_SATS));
    assert_eq!(parse_btc_amount("21000000.00000000"), Ok(MAX_MONEY_SATS));
    assert_eq!(
        parse_btc_amount("21000000.00000001"),
        Err(Bip21Error::AmountOutOfRange)
    );
    assert_eq!(
        parse_btc_amount("18446744073709551616"),
        Err(Bip21Error::AmountOutOfRange)
    );

    for bad_amt in ["", ".", "50,000.00", "+1", "-1", "1e5", "1.2.3", "1%2e0", " 1"] {
        assert_eq!(
            parse_btc_amount(bad_amt),
            Err(Bip21Error::InvalidAmount),
            "accepted bad amount {bad_amt:?}"
        );
    }

    // L-261216-b35j: duplicate parameter pollution is refused.
    assert_eq!(
        parse_bip21("bitcoin:bc1qxyz?amount=1&amount=2"),
        Err(Bip21Error::DuplicateParam)
    );
    assert_eq!(
        parse_bip21("bitcoin:bc1qxyz?label=a&label=b"),
        Err(Bip21Error::DuplicateParam)
    );
    assert_eq!(
        parse_bip21("bitcoin:bc1qxyz?message=a&message=b"),
        Err(Bip21Error::DuplicateParam)
    );

    // Authority slashes, empty address, fragments, bad escapes, bare '?', and oversize URIs.
    assert_eq!(
        parse_bip21("bitcoin://bc1qxyz?amount=1"),
        Err(Bip21Error::Syntax)
    );
    assert_eq!(
        parse_bip21("bitcoin:?amount=1"),
        Err(Bip21Error::EmptyOrInvalidAddress)
    );
    assert_eq!(parse_bip21("bitcoin:bc1qxyz?"), Err(Bip21Error::Syntax));
    assert_eq!(
        parse_bip21("bitcoin:bc1qxyz?amount=1&"),
        Err(Bip21Error::Syntax)
    );
    assert_eq!(
        parse_bip21("bitcoin:bc1qxyz?amount=1#frag"),
        Err(Bip21Error::Syntax)
    );
    assert_eq!(
        parse_bip21("bitcoin:bc1qxyz?label=bad%2"),
        Err(Bip21Error::PercentEncoding)
    );
    assert_eq!(
        parse_bip21("bitcoin:bc1qxyz?label=%FF"),
        Err(Bip21Error::PercentEncoding)
    );

    let at_limit = format!(
        "bitcoin:bc1qxyz?message={}",
        "a".repeat(MAX_BIP21_LEN - "bitcoin:bc1qxyz?message=".len())
    );
    assert_eq!(at_limit.len(), MAX_BIP21_LEN);
    assert!(parse_bip21(&at_limit).is_ok());

    let over_limit = format!("{at_limit}a");
    assert_eq!(parse_bip21(&over_limit), Err(Bip21Error::Size));
}

#[test]
fn review_findings_children_template_eckey_secret_and_canonical_origin() {
    let key_bytes =
        hex_decode("02bbb97cf9efa176b738efd6ee1d4d0fa391a973394fbc16e4c5e78e536cd14d2d").unwrap();
    let chain_code =
        hex_decode("4b4693e1f794206ed1355b838da24949a92b63d02e58910bf3bd3d9c242281e6").unwrap();

    // Helper building a `crypto-hdkey` with custom origin steps and children CBOR array body.
    let build_hdkey_with_children = |origin_steps: &[(u32, bool)],
                                     children_items: Option<&[u8]>,
                                     children_array_len: u64,
                                     coin_info: Option<(u32, u64)>|
     -> Vec<u8> {
        let mut hd = Vec::new();
        let mut map_count = 4u64; // 3, 4, 6, 8
        if coin_info.is_some() {
            map_count += 1;
        }
        if children_items.is_some() {
            map_count += 1;
        }
        write_map_head(&mut hd, map_count);
        write_uint(&mut hd, 3);
        write_bytes(&mut hd, &key_bytes);
        write_uint(&mut hd, 4);
        write_bytes(&mut hd, &chain_code);
        if let Some((ct, net)) = coin_info {
            write_uint(&mut hd, 5);
            write_tag(&mut hd, 40305);
            write_map_head(&mut hd, 2);
            write_uint(&mut hd, 1);
            write_uint(&mut hd, ct as u64);
            write_uint(&mut hd, 2);
            write_uint(&mut hd, net);
        }
        write_uint(&mut hd, 6);
        write_tag(&mut hd, 40304);
        write_map_head(&mut hd, 3);
        write_uint(&mut hd, 1);
        write_array_head(&mut hd, (origin_steps.len() * 2) as u64);
        for &(idx, hard) in origin_steps {
            write_uint(&mut hd, idx as u64);
            write_bool(&mut hd, hard);
        }
        write_uint(&mut hd, 2);
        write_uint(&mut hd, 0x37b5_eed4);
        write_uint(&mut hd, 3);
        write_uint(&mut hd, origin_steps.len() as u64);
        if let Some(ch_bytes) = children_items {
            write_uint(&mut hd, 7);
            write_tag(&mut hd, 40304);
            write_map_head(&mut hd, 1);
            write_uint(&mut hd, 1);
            write_array_head(&mut hd, children_array_len);
            hd.extend_from_slice(ch_bytes);
        }
        write_uint(&mut hd, 8);
        write_uint(&mut hd, 0xcec7_070c);
        hd
    };

    let std_origin = [(86, true), (1, true), (0, true)];

    // 1. Codex P2 finding: nonstandard children `<2;3>/*` MUST be rejected, whereas `<0;1>/*`
    //    and `[0,1]/*` succeed. Single-branch `0/*` and empty `[]` are refused too: aegis-check
    //    derives both branches, so enrolling `0/*` would trust `1/*` outputs as owner change.
    let mut pair_0_1 = Vec::new();
    write_array_head(&mut pair_0_1, 4);
    write_uint(&mut pair_0_1, 0);
    write_bool(&mut pair_0_1, false);
    write_uint(&mut pair_0_1, 1);
    write_bool(&mut pair_0_1, false);
    write_array_head(&mut pair_0_1, 0);
    write_bool(&mut pair_0_1, false);
    let ok_pair = ur::encode_single(
        "crypto-hdkey",
        &build_hdkey_with_children(&std_origin, Some(&pair_0_1), 3, None),
    );
    assert!(decode_single_account(&ok_pair).is_ok());

    let mut range_0_1 = Vec::new();
    write_array_head(&mut range_0_1, 2);
    write_uint(&mut range_0_1, 0);
    write_uint(&mut range_0_1, 1);
    write_bool(&mut range_0_1, false);
    write_array_head(&mut range_0_1, 0);
    write_bool(&mut range_0_1, false);
    let ok_range = ur::encode_single(
        "crypto-hdkey",
        &build_hdkey_with_children(&std_origin, Some(&range_0_1), 4, None),
    );
    assert!(decode_single_account(&ok_range).is_ok());

    let mut zero_star = Vec::new();
    write_uint(&mut zero_star, 0);
    write_bool(&mut zero_star, false);
    write_array_head(&mut zero_star, 0);
    write_bool(&mut zero_star, false);
    let ok_zero_star = ur::encode_single(
        "crypto-hdkey",
        &build_hdkey_with_children(&std_origin, Some(&zero_star), 4, None),
    );
    assert_eq!(
        decode_single_account(&ok_zero_star).err(),
        Some(AccountError::InvalidPath),
        "single-branch 0/* must be refused"
    );

    let empty_children = ur::encode_single(
        "crypto-hdkey",
        &build_hdkey_with_children(&std_origin, Some(&[]), 0, None),
    );
    assert_eq!(
        decode_single_account(&empty_children).err(),
        Some(AccountError::InvalidPath),
        "empty children must be refused as a path error"
    );

    let mut pair_2_3 = Vec::new();
    write_array_head(&mut pair_2_3, 4);
    write_uint(&mut pair_2_3, 2);
    write_bool(&mut pair_2_3, false);
    write_uint(&mut pair_2_3, 3);
    write_bool(&mut pair_2_3, false);
    write_array_head(&mut pair_2_3, 0);
    write_bool(&mut pair_2_3, false);
    let bad_pair_2_3 = ur::encode_single(
        "crypto-hdkey",
        &build_hdkey_with_children(&std_origin, Some(&pair_2_3), 3, None),
    );
    assert_eq!(
        decode_single_account(&bad_pair_2_3),
        Err(AccountError::InvalidPath),
        "<2;3>/* must be refused"
    );

    let mut branch_2_star = Vec::new();
    write_uint(&mut branch_2_star, 2);
    write_bool(&mut branch_2_star, false);
    write_array_head(&mut branch_2_star, 0);
    write_bool(&mut branch_2_star, false);
    let bad_2_star = ur::encode_single(
        "crypto-hdkey",
        &build_hdkey_with_children(&std_origin, Some(&branch_2_star), 4, None),
    );
    assert_eq!(
        decode_single_account(&bad_2_star),
        Err(AccountError::InvalidPath),
        "2/* must be refused"
    );

    let mut bare_wildcard = Vec::new();
    write_array_head(&mut bare_wildcard, 0);
    write_bool(&mut bare_wildcard, false);
    let bad_bare_star = ur::encode_single(
        "crypto-hdkey",
        &build_hdkey_with_children(&std_origin, Some(&bare_wildcard), 2, None),
    );
    assert_eq!(
        decode_single_account(&bad_bare_star),
        Err(AccountError::InvalidPath),
        "bare * without external/internal branch must be refused"
    );

    // 2. Canonical [purpose', coin', account'] origin enforcement across descriptor wrappers:
    //    `wpkh` wrapping `[48', 0', 0']` or depth-2 `[84', 0']` or unknown coin `[84', 5', 0']` is refused.
    let wrap_in_v2_wpkh = |hd_cbor: &[u8]| -> String {
        let mut od = Vec::new();
        write_tag(&mut od, 40308);
        write_map_head(&mut od, 2);
        write_uint(&mut od, 1);
        write_text(&mut od, "wpkh(@0/<0;1>/*)");
        write_uint(&mut od, 2);
        write_array_head(&mut od, 1);
        write_tag(&mut od, 40303);
        od.extend_from_slice(hd_cbor);
        ur::encode_single("output-descriptor", &od)
    };
    let hd_p48 = build_hdkey_with_children(&[(48, true), (0, true), (0, true)], None, 0, None);
    assert_eq!(
        decode_single_account(&wrap_in_v2_wpkh(&hd_p48)),
        Err(AccountError::UnsupportedDescriptor)
    );
    let hd_depth2 = build_hdkey_with_children(&[(84, true), (0, true)], None, 0, None);
    assert_eq!(
        decode_single_account(&wrap_in_v2_wpkh(&hd_depth2)),
        Err(AccountError::InvalidPath)
    );
    let hd_coin5 = build_hdkey_with_children(&[(84, true), (5, true), (0, true)], None, 0, None);
    assert_eq!(
        decode_single_account(&wrap_in_v2_wpkh(&hd_coin5)),
        Err(AccountError::UnsupportedCoin)
    );

    // Single-branch `@0/0/*` descriptor templates are refused for every script, while the
    // two-branch `@0/<0;1>/*` form of the same key enrolls (aegis-check derives both branches).
    let wrap_v2 = |template: &str, hd_cbor: &[u8]| -> String {
        let mut od = Vec::new();
        write_tag(&mut od, 40308);
        write_map_head(&mut od, 2);
        write_uint(&mut od, 1);
        write_text(&mut od, template);
        write_uint(&mut od, 2);
        write_array_head(&mut od, 1);
        write_tag(&mut od, 40303);
        od.extend_from_slice(hd_cbor);
        ur::encode_single("output-descriptor", &od)
    };
    for (purpose, two_branch, single_branch) in [
        (84, "wpkh(@0/<0;1>/*)", "wpkh(@0/0/*)"),
        (86, "tr(@0/<0;1>/*)", "tr(@0/0/*)"),
        (49, "sh(wpkh(@0/<0;1>/*))", "sh(wpkh(@0/0/*))"),
        (44, "pkh(@0/<0;1>/*)", "pkh(@0/0/*)"),
    ] {
        let hd = build_hdkey_with_children(&[(purpose, true), (0, true), (0, true)], None, 0, None);
        assert!(
            decode_single_account(&wrap_v2(two_branch, &hd)).is_ok(),
            "{two_branch} must enroll"
        );
        assert_eq!(
            decode_single_account(&wrap_v2(single_branch, &hd)),
            Err(AccountError::UnsupportedDescriptor),
            "{single_branch} must be refused"
        );
    }

    // 3. Lying `crypto-eckey` (`is-private: false` with 0x00-prefixed 33-byte secret or 32-byte raw secret)
    //    bundled alongside a valid BIP84 descriptor inside `crypto-account` MUST reject the whole bundle.
    let valid_hd = build_hdkey_with_children(&[(84, true), (0, true), (0, true)], None, 0, None);
    let build_bundle_with_eckey = |ec_bytes: &[u8]| -> String {
        let mut acc = Vec::new();
        write_map_head(&mut acc, 2);
        write_uint(&mut acc, 1);
        write_uint(&mut acc, 0x37b5_eed4);
        write_uint(&mut acc, 2);
        write_array_head(&mut acc, 2);
        // Entry 0: valid wpkh(hdkey)
        write_tag(&mut acc, 308);
        write_tag(&mut acc, 404);
        write_tag(&mut acc, 303);
        acc.extend_from_slice(&valid_hd);
        // Entry 1: pkh(eckey { 2: false, 3: ec_bytes })
        write_tag(&mut acc, 308);
        write_tag(&mut acc, 403);
        write_tag(&mut acc, 306);
        write_map_head(&mut acc, 2);
        write_uint(&mut acc, 2);
        write_bool(&mut acc, false);
        write_uint(&mut acc, 3);
        write_bytes(&mut acc, ec_bytes);
        ur::encode_single("crypto-account", &acc)
    };
    let mut zero_prefixed_secret = vec![0x00u8];
    zero_prefixed_secret.extend_from_slice(&[0x42u8; 32]);
    assert_eq!(
        decode_single_account(&build_bundle_with_eckey(&zero_prefixed_secret)),
        Err(AccountError::PrivateKey)
    );
    assert_eq!(
        decode_single_account(&build_bundle_with_eckey(&[0x42u8; 32])),
        Err(AccountError::PrivateKey)
    );
    assert_eq!(
        decode_single_account(&build_bundle_with_eckey(&[0x05u8; 33])),
        Err(AccountError::InvalidPublicKey)
    );

    // 4. BCR-2020-007 `crypto-coin-info` {0, 1, 60} x {0, 1} matrix:
    //    `type: 0` = Bitcoin (mainnet when network=0, testnet when network=1 per BCR-2020-007 CDDL);
    //    `type: 1` = SLIP-44 Testnet (conflicts with network=0, valid with network=1);
    //    `type: 60` = non-Bitcoin (UnsupportedCoin).
    let ok_btc_main = build_hdkey_with_children(&[(86, true), (0, true), (0, true)], None, 0, Some((0, 0)));
    assert_eq!(HdKey::from_cbor(&ok_btc_main).unwrap().network, CoinNetwork::Mainnet);

    let ok_btc_test = build_hdkey_with_children(&[(86, true), (1, true), (0, true)], None, 0, Some((0, 1)));
    assert_eq!(HdKey::from_cbor(&ok_btc_test).unwrap().network, CoinNetwork::Testnet);

    let conflict_slip44_test_net0 =
        build_hdkey_with_children(&[(86, true), (1, true), (0, true)], None, 0, Some((1, 0)));
    assert_eq!(
        HdKey::from_cbor(&conflict_slip44_test_net0),
        Err(AccountError::NetworkMismatch)
    );

    let ok_slip44_test_net1 =
        build_hdkey_with_children(&[(86, true), (1, true), (0, true)], None, 0, Some((1, 1)));
    assert_eq!(HdKey::from_cbor(&ok_slip44_test_net1).unwrap().network, CoinNetwork::Testnet);

    for net in [0u64, 1u64] {
        let eth_ci =
            build_hdkey_with_children(&[(86, true), (0, true), (0, true)], None, 0, Some((60, net)));
        assert_eq!(HdKey::from_cbor(&eth_ci), Err(AccountError::UnsupportedCoin));
    }
}

#[test]
fn security_review_round2_bip21_and_account_hardening() {
    use aegis_qr::account::{KeyPath, PathStep};

    // 1. BIP 21 case-insensitive query parameter matching & duplicate smuggling (`L-261216-b35j`).
    let upper_q = parse_bip21(
        "BITCOIN:BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4?AMOUNT=0.001&LABEL=Alice&MESSAGE=Invoice%2042",
    )
    .expect("uppercase BIP 21 query keys must parse");
    assert_eq!(upper_q.amount_sats, Some(100_000));
    assert_eq!(upper_q.label.as_deref(), Some("Alice"));
    assert_eq!(upper_q.message.as_deref(), Some("Invoice 42"));

    assert_eq!(
        parse_bip21(
            "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?Amount=0.001&amount=0.50"
        ),
        Err(Bip21Error::DuplicateParam),
        "mixed-case duplicate amount must fail closed"
    );
    assert_eq!(
        parse_bip21("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?Memo=1&memo=2"),
        Err(Bip21Error::DuplicateParam),
        "duplicate optional query keys must fail closed"
    );

    // 2. BIP 21 mixed-case Bech32, non-address punctuation, raw `?` in keys, and control/BiDi escapes.
    assert_eq!(
        parse_bip21("bitcoin:bc1qW508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
        Err(Bip21Error::EmptyOrInvalidAddress),
        "mixed-case Bech32 must fail"
    );
    assert_eq!(
        parse_bip21("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245!"),
        Err(Bip21Error::EmptyOrInvalidAddress),
        "non-Base58 punctuation must fail"
    );
    assert_eq!(
        parse_bip21("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?foo?req-bar=1"),
        Err(Bip21Error::Syntax),
        "raw '?' inside query key must fail"
    );
    for bad_escape in [
        "evil%00null",
        "line%0Abreak",
        "c1%C2%85nel",
        "rlo%E2%80%AEspoof",
        "lri%E2%81%A6spoof",
        "ls%E2%80%A8break",
        "ps%E2%80%A9break",
    ] {
        let uri = format!(
            "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?label={bad_escape}"
        );
        assert_eq!(
            parse_bip21(&uri),
            Err(Bip21Error::PercentEncoding),
            "control/BiDi escape {bad_escape} must be rejected"
        );
    }

    // 3. Mixed Mainnet + Testnet and duplicate same-kind descriptors in a single account bundle.
    let key_a =
        hex_decode("02bbb97cf9efa176b738efd6ee1d4d0fa391a973394fbc16e4c5e78e536cd14d2d").unwrap();
    let key_b =
        hex_decode("03fd433450b6924b4f7efdd5d1ed017d364be95ab2b592dc8bddb3b00c1c24f63f").unwrap();
    let cc =
        hex_decode("4b4693e1f794206ed1355b838da24949a92b63d02e58910bf3bd3d9c242281e6").unwrap();

    let mk_hd = |pub_key: &[u8],
                 steps: &[(u32, bool)],
                 depth_override: Option<u8>,
                 with_pair_children: bool,
                 name_len: Option<usize>|
     -> Vec<u8> {
        let mut hd = Vec::new();
        let mut count = 4u64; // 3, 4, 6, 8
        if with_pair_children {
            count += 1;
        }
        if name_len.is_some() {
            count += 1;
        }
        write_map_head(&mut hd, count);
        write_uint(&mut hd, 3);
        write_bytes(&mut hd, pub_key);
        write_uint(&mut hd, 4);
        write_bytes(&mut hd, &cc);
        write_uint(&mut hd, 6);
        write_tag(&mut hd, 40304);
        write_map_head(&mut hd, 3);
        write_uint(&mut hd, 1);
        write_array_head(&mut hd, (steps.len() * 2) as u64);
        for &(idx, hard) in steps {
            write_uint(&mut hd, idx as u64);
            write_bool(&mut hd, hard);
        }
        write_uint(&mut hd, 2);
        write_uint(&mut hd, 0x37b5_eed4);
        write_uint(&mut hd, 3);
        write_uint(&mut hd, depth_override.unwrap_or(steps.len() as u8) as u64);
        if with_pair_children {
            write_uint(&mut hd, 7);
            write_tag(&mut hd, 40304);
            write_map_head(&mut hd, 1);
            write_uint(&mut hd, 1);
            write_array_head(&mut hd, 3);
            write_array_head(&mut hd, 4);
            write_uint(&mut hd, 0);
            write_bool(&mut hd, false);
            write_uint(&mut hd, 1);
            write_bool(&mut hd, false);
            write_array_head(&mut hd, 0);
            write_bool(&mut hd, false);
        }
        write_uint(&mut hd, 8);
        write_uint(&mut hd, 0xcec7_070c);
        if let Some(nlen) = name_len {
            write_uint(&mut hd, 9);
            write_text(&mut hd, &"n".repeat(nlen));
        }
        hd
    };

    let hd_main_wpkh = mk_hd(&key_a, &[(84, true), (0, true), (0, true)], None, false, None);
    let hd_test_pkh = mk_hd(&key_a, &[(44, true), (1, true), (0, true)], None, false, None);
    let mut mixed_net_acc = Vec::new();
    write_map_head(&mut mixed_net_acc, 2);
    write_uint(&mut mixed_net_acc, 1);
    write_uint(&mut mixed_net_acc, 0x37b5_eed4);
    write_uint(&mut mixed_net_acc, 2);
    write_array_head(&mut mixed_net_acc, 2);
    write_tag(&mut mixed_net_acc, 308);
    write_tag(&mut mixed_net_acc, 404);
    write_tag(&mut mixed_net_acc, 303);
    mixed_net_acc.extend_from_slice(&hd_main_wpkh);
    write_tag(&mut mixed_net_acc, 308);
    write_tag(&mut mixed_net_acc, 403);
    write_tag(&mut mixed_net_acc, 303);
    mixed_net_acc.extend_from_slice(&hd_test_pkh);
    assert_eq!(
        decode_single_account(&ur::encode_single("crypto-account", &mixed_net_acc)),
        Err(AccountError::NetworkMismatch)
    );

    let hd_main_wpkh_b = mk_hd(&key_b, &[(84, true), (0, true), (0, true)], None, false, None);
    let mut dup_kind_acc = Vec::new();
    write_map_head(&mut dup_kind_acc, 2);
    write_uint(&mut dup_kind_acc, 1);
    write_uint(&mut dup_kind_acc, 0x37b5_eed4);
    write_uint(&mut dup_kind_acc, 2);
    write_array_head(&mut dup_kind_acc, 2);
    write_tag(&mut dup_kind_acc, 308);
    write_tag(&mut dup_kind_acc, 404);
    write_tag(&mut dup_kind_acc, 303);
    dup_kind_acc.extend_from_slice(&hd_main_wpkh);
    write_tag(&mut dup_kind_acc, 308);
    write_tag(&mut dup_kind_acc, 404);
    write_tag(&mut dup_kind_acc, 303);
    dup_kind_acc.extend_from_slice(&hd_main_wpkh_b);
    assert_eq!(
        decode_single_account(&ur::encode_single("crypto-account", &dup_kind_acc)),
        Err(AccountError::UnsupportedDescriptor)
    );

    // 4. `decode_single_hdkey` / `to_xpub` on non-Bitcoin `84'/60'/0'` and `origin.depth < components.len()`.
    let hd_eth = mk_hd(&key_a, &[(84, true), (60, true), (0, true)], None, false, None);
    assert_eq!(
        decode_single_hdkey(&ur::encode_single("hdkey", &hd_eth)),
        Err(AccountError::UnsupportedCoin)
    );

    let hd_bad_depth = mk_hd(&key_a, &[(84, true), (0, true)], Some(0), false, None);
    assert_eq!(
        decode_single_hdkey(&ur::encode_single("hdkey", &hd_bad_depth)),
        Err(AccountError::IncompleteOrigin)
    );
    let mut k_struct = HdKey::from_cbor(&hd_main_wpkh).unwrap();
    k_struct.origin = Some(KeyPath {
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
        source_fingerprint: Some([0x37, 0xb5, 0xee, 0xd4]),
        depth: Some(0),
    });
    assert_eq!(k_struct.to_xpub(), Err(AccountError::IncompleteOrigin));
    // A depth beyond the listed steps names a longer path than the origin shows.
    let set_depth = |k: &mut HdKey, d| k.origin.as_mut().unwrap().depth = Some(d);
    set_depth(&mut k_struct, 3);
    assert_eq!(k_struct.to_xpub(), Err(AccountError::IncompleteOrigin));
    set_depth(&mut k_struct, 2);
    assert!(k_struct.to_xpub().is_ok());

    // 4b. A 0x02/0x03 prefix is not enough: x must be on secp256k1. x = p is out
    //     of range; x = 5 has no y, since 5^3 + 7 = 132 is not a square mod p
    //     (Euler's criterion). x = 1 is on the curve (8 is a square).
    let steps = [(84, true), (0, true), (0, true)];
    let mut point = [0u8; 33];
    for prefix in [2u8, 3] {
        point[0] = prefix;
        for (x, ok) in [(5u8, false), (1, true)] {
            point[32] = x;
            let hd = mk_hd(&point, &steps, None, false, None);
            let got = decode_single_hdkey(&ur::encode_single("hdkey", &hd)).map(|_| ());
            let want = if ok { Ok(()) } else { Err(AccountError::InvalidPublicKey) };
            assert_eq!(got, want, "x = {x}");
        }
        // SEC 1 libraries also read 0x05 and an x, which is no BIP 32 key.
        point[0] = 5;
        let hd = mk_hd(&point, &steps, None, false, None);
        assert_eq!(
            decode_single_hdkey(&ur::encode_single("hdkey", &hd)).map(|_| ()),
            Err(AccountError::InvalidPublicKey)
        );
        let mut p = hex_decode("02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
            .unwrap();
        p[0] = prefix;
        let hd = mk_hd(&p, &steps, None, false, None);
        assert_eq!(
            decode_single_account(&ur::encode_single("hdkey", &hd)),
            Err(AccountError::InvalidPublicKey)
        );
    }

    // 5. v2 `output-descriptor`: BIP 380 `#checksum`, double-multipath rejection, and skipped `pk(...)` validation.
    let mk_v2_od = |src: &str, key_cbors: Option<&[Vec<u8>]>| -> Vec<u8> {
        let mut od = Vec::new();
        write_tag(&mut od, 40308);
        write_map_head(&mut od, if key_cbors.is_some() { 2 } else { 1 });
        write_uint(&mut od, 1);
        write_text(&mut od, src);
        if let Some(ks) = key_cbors {
            write_uint(&mut od, 2);
            write_array_head(&mut od, ks.len() as u64);
            for k in ks {
                write_tag(&mut od, 40303);
                od.extend_from_slice(k);
            }
        }
        od
    };

    let bad_csum = mk_v2_od("wpkh(@0/<0;1>/*)#00000000", Some(core::slice::from_ref(&hd_main_wpkh)));
    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &bad_csum)),
        Err(AccountError::UnsupportedDescriptor)
    );
    let good_csum = mk_v2_od("wpkh(@0/<0;1>/*)#tjn2smvh", Some(core::slice::from_ref(&hd_main_wpkh)));
    assert!(decode_single_account(&ur::encode_single("output-descriptor", &good_csum)).is_ok());

    let hd_with_children = mk_hd(&key_a, &[(86, true), (0, true), (0, true)], None, true, None);
    let double_multi = mk_v2_od(
        "tr(@0/<0;1>/*)#n3cue0ad",
        Some(core::slice::from_ref(&hd_with_children)),
    );
    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &double_multi)),
        Err(AccountError::InvalidPath),
        "double-multipath @0/<0;1>/* + hdkey.children must be refused"
    );
    let single_multi = mk_v2_od(
        "tr(@0)#2zpxc4y8",
        Some(core::slice::from_ref(&hd_with_children)),
    );
    assert!(decode_single_account(&ur::encode_single("output-descriptor", &single_multi)).is_ok());

    // Malformed skipped `pk(...)` in `account-descriptor` bundle must fail closed.
    for bad_skipped in [
        mk_v2_od("pk(@0", Some(core::slice::from_ref(&hd_main_wpkh))),
        mk_v2_od("pk(foo)", Some(core::slice::from_ref(&hd_main_wpkh))),
        mk_v2_od("pk(@0)", None),
    ] {
        let mut acc = Vec::new();
        write_tag(&mut acc, 40311);
        write_map_head(&mut acc, 2);
        write_uint(&mut acc, 1);
        write_uint(&mut acc, 0x37b5_eed4);
        write_uint(&mut acc, 2);
        write_array_head(&mut acc, 2);
        acc.extend_from_slice(&good_csum);
        acc.extend_from_slice(&bad_skipped);
        assert_eq!(
            decode_single_account(&ur::encode_single("account-descriptor", &acc)),
            Err(AccountError::UnsupportedDescriptor)
        );
    }

    // 6. L-261216-9he4: n / n+1 CBOR boundary tests for MAX_PATH_DEPTH (16), MAX_MULTI_KEYS (20),
    //    MAX_DESCRIPTORS (32), and 256 / 512-byte text caps.
    let steps_16: Vec<(u32, bool)> = (0..16).map(|i| (i, false)).collect();
    let steps_17: Vec<(u32, bool)> = (0..17).map(|i| (i, false)).collect();
    assert!(HdKey::from_cbor(&mk_hd(&key_a, &steps_16, None, false, None)).is_ok());
    assert_eq!(
        HdKey::from_cbor(&mk_hd(&key_a, &steps_17, None, false, None)),
        Err(AccountError::InvalidPath)
    );

    assert!(HdKey::from_cbor(&mk_hd(&key_a, &[(84, true), (0, true), (0, true)], None, false, Some(256))).is_ok());
    assert_eq!(
        HdKey::from_cbor(&mk_hd(&key_a, &[(84, true), (0, true), (0, true)], None, false, Some(257))),
        Err(AccountError::Size)
    );

    let keys_20: Vec<Vec<u8>> = (0..20).map(|_| hd_main_wpkh.clone()).collect();
    let keys_21: Vec<Vec<u8>> = (0..21).map(|_| hd_main_wpkh.clone()).collect();
    let multi_ok = mk_v2_od("wsh(multi(2,@0,@1))", Some(&keys_20));
    let multi_over = mk_v2_od("wsh(multi(2,@0,@1))", Some(&keys_21));
    let wrap_bundle = |entries: &[Vec<u8>]| -> String {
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
    assert!(decode_single_account(&wrap_bundle(&[good_csum.clone(), multi_ok])).is_ok());
    assert_eq!(
        decode_single_account(&wrap_bundle(&[good_csum.clone(), multi_over])),
        Err(AccountError::UnsupportedDescriptor)
    );

    let valid_skipped_pk = mk_v2_od("pk(@0)#nn3klcel", Some(core::slice::from_ref(&hd_main_wpkh)));
    let mut descs_32 = vec![good_csum.clone()];
    for _ in 0..31 {
        descs_32.push(valid_skipped_pk.clone());
    }
    assert_eq!(descs_32.len(), 32);
    assert!(decode_single_account(&wrap_bundle(&descs_32)).is_ok());
    let mut descs_33 = descs_32;
    descs_33.push(valid_skipped_pk);
    assert_eq!(
        decode_single_account(&wrap_bundle(&descs_33)),
        Err(AccountError::UnsupportedDescriptor)
    );

    // 512 vs 513-byte v2 source text cap (`wsh(multi(1,@0,...))` padded with valid `@0` refs).
    let prefix = "wsh(multi(1,@0";
    let suffix = "))";
    let mut src_512 = String::from(prefix);
    while src_512.len() + 3 + suffix.len() <= 512 {
        src_512.push_str(",@0");
    }
    // Pad the final key index digits so total length is exactly 512.
    let rem = 512 - src_512.len() - suffix.len();
    for _ in 0..rem {
        src_512.push('0');
    }
    src_512.push_str(suffix);
    assert_eq!(src_512.len(), 512);
    let od_512 = mk_v2_od(&src_512, Some(core::slice::from_ref(&hd_main_wpkh)));
    assert!(decode_single_account(&wrap_bundle(&[good_csum.clone(), od_512])).is_ok());

    let mut src_513 = src_512[..510].to_string();
    src_513.push_str("0))");
    assert_eq!(src_513.len(), 513);
    let od_513 = mk_v2_od(&src_513, Some(core::slice::from_ref(&hd_main_wpkh)));
    assert_eq!(
        decode_single_account(&wrap_bundle(&[good_csum, od_513])),
        Err(AccountError::Size)
    );
}

