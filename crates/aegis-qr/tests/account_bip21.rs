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

    // Wrap the same key in a v2 `ur:output-descriptor` with multipath `"tr(@0/<0;1>/*)#abcd1234"`.
    let mut od = Vec::new();
    write_tag(&mut od, 40308);
    write_map_head(&mut od, 2);
    write_uint(&mut od, 1);
    write_text(&mut od, "tr(@0/<0;1>/*)#abcd1234");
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

    // 1. Codex P2 finding: nonstandard children `<2;3>/*` MUST be rejected, whereas `<0;1>/*`,
    //    `[0,1]/*`, `0/*`, and empty `[]` succeed.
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
    assert!(decode_single_account(&ok_zero_star).is_ok());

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
