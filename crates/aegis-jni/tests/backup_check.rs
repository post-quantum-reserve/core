//! The backup check by spare signer and the recovery card (§4.5, §11.1),
//! driven the way the app drives them.
//!
//! The spare signer's QR is the published BCR-2020-015 `crypto-account` vector
//! (master fingerprint 37b5eed4). The other account is BIP 84's test vector
//! (73c5da0a).

use aegis_check::address::Network;
use aegis_check::backup::Difference;
use aegis_jni::app::{parse_descriptor, App, Sink};
use aegis_jni::codec::{BackupMethod, BackupRecord};
use aegis_jni::describe::backup_difference;
use aegis_qr::ur::{decode_single, encode_single, UrEncoder};
use serde_json::{json, Value};

const NOW: u64 = 1_800_000_000;
const SPARE_QR: &str = "ur:crypto-account/oeadcyemrewytyaolttaadeetaadmutaaddloxaxhdclaxwmfmdeiamecsdsemgtvsjzcncygrkowtrontzschgezokstswkkscfmklrtauteyaahdcxiehfonurdppfyntapejpproypegrdawkgmaewejlsfdtsrfybdehcaflmtrlbdhpamtaaddyoeadlncsdwykaeykaeykaocyemrewytyaycynlytsnyltaadeetaadmhtaadmwtaaddloxaxhdclaostvelfemdyynwydwyaievosrgmambklovabdgypdglldvespsthysadamhpmjeinaahdcxntdllnaaeykoytdacygegwhgjsiyonpywmcmrpwphsvodsrerozsbyaxluzcoxdpamtaaddyoeadlncsehykaeykaeykaocyemrewytyaycypdbskeuytaadeetaadmwtaaddloxaxhdclaxzcfxeegdrpmogrgwkbzctlttweadkiengrwlhtprremouoluutqdpfbncedkynfhaahdcxjpwevdeogthttkmeswzcolcpsaahcfnshkhtehytclmnteatmoteadtlwynnftloamtaaddyoeadlncsghykaeykaeykaocyemrewytyaycybthlvytstaadeetaadmhtaadnytaaddloxaxhdclaxhhsnhdrpftdwuocntilydibehnecmovdfekpjkclcslasbhkpawsaddmcmmnahnyaahdcxlotedtndfymyltclhlmtpfsadscnhtztaolbnnkistaedegwfmmedreetnwmcycnamtaaddyoeadlfcsdpykaocyemrewytyaycyemrewytytaadeetaadmhtaadmetaadnytaaddloxaxhdclaxdwkswmztpytnswtsecnblfbayajkdldeclqzzolrsnhljedsgminetytbnahatbyaahdcxkkguwsvyimjkvwteytwztyswvendtpmncpasfrrylprnhtkblndrgrmkoyjtbkrpamtaaddyoeadlocsdyykaeykaeykadykaocyemrewytyaycyhkrpnddrtaadeetaadmetaadnytaaddloxaxhdclaohnhffmvsbndslrfgclpfjejyatbdpebacnzokotofxntaoemvskpaowmryfnotfgaahdcxdlnbvecentssfsssgylnhkrstoytecrdlyadrekirfaybglahltalsrfcaeerobwamtaaddyoeadlocsdyykaeykaeykaoykaocyemrewytyaycyhkrpnddrtaadeetaadnltaaddloxaxhdclaorkrhkeytwsoykorletwstbwycagtbsotmeptjkesgwrfcmveskvdmngujzttgtdpaahdcxgrfgmuvyylmwcxjtttechplslgoegagaptdniatidmhdmebdwfryfsnsdkcplyvaamtaaddyoeadlncshfykaeykaeykaocyemrewytyaycytostatbngmdavolk";
/// BCR-2020-015: the BIP 84 and BIP 86 accounts that QR carries.
const ACCOUNT: &str = "wpkh([37b5eed4/84'/0'/0']xpub6BkU445MSEBXbPjD3g2c2ch6mn8yy1SXXQUM7EwjgYiq6Wt1NDwDZ45npqWcV8uQC5oi2gHuVukoCoZZyT4HKq8EpotPMqGqxdZRuapCQ23)";
const TAPROOT: &str = "tr([37b5eed4/86'/0'/0']xpub6DAvL2L5bgGSpDygSQUDpjwE47saoMk2rSRtYhN7Dma7HvnFLTXNrcSC1AmEN8G2SCD958bUwgc6Bew4sAFa2kqYynF8Rmu6P5jMt2FDPtm)";
/// The same vector's BIP 44 and BIP 49 accounts.
const LEGACY: &str = "pkh([37b5eed4/44'/0'/0']xpub6CnQkivUEH9bSbWVWfDLCtigKKgnSWGaVSRyCbN2QNBJzuvHT1vUQpgSpY1NiVvoeNEuVwk748Cn9G3NtbQB1aGGsEL7aYEnjVWgjj9tefu)";
const NESTED: &str = "sh(wpkh([37b5eed4/49'/0'/0']xpub6CtR1iF4dZPkEyXDwVf3HE74tSwXNMcHtBzX4gwz2UnPhJ54Jz5unHx2syYCCDkvVUmsmoYTmcaHXe1wJppvct4GMMaN5XAbRk7yGScRSte))";
/// `OTHER`'s key re-encoded outside this code with test-network (`vpub`)
/// version bytes, at the test-network path.
const TEST_NET: &str = "wpkh([73c5da0a/84'/1'/0']vpub5YvMuJNjRSYon44z9QmCfdf8SqJRVNvz6m55Qy5iVjZQxDfUgtiQjnc7CC1fAbED2tAGCZRERUfvtn2DstZGU6HMns6dXXH2wujSc2wfi2x)";
/// BIP 84 test vector, account 0.
const OTHER: &str = "wpkh([73c5da0a/84h/0h/0h]zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs)";
/// BCR-2020-007 test vector 1: a private master key.
const PRIVATE_QR: &str = "ur:hdkey/otadykaxhdclaevswfdmjpfswpwkahcywspsmndwmusoskprbbehetchsnpfcybbmwrhchspfxjeecaahdcxltfszmlyrtdlgmhfcnzcctvwcmkbpsftgonbgauefsehgrqzdmvodizmweemtlaybakiylat";

/// A sink that keeps the last write, and refuses config writes unless `auth`.
#[derive(Default)]
struct Mem {
    auth: bool,
    fail: bool,
    last: Option<(Vec<u8>, Vec<u8>)>,
}

impl Sink for Mem {
    fn write(&mut self, c: &[u8], changed: bool, l: &[u8]) -> Result<(), String> {
        if self.fail || (changed && !self.auth) {
            return Err("refused".into());
        }
        self.last = Some((c.to_vec(), l.to_vec()));
        Ok(())
    }
}

fn enrolled(descriptor: &str) -> (App, Mem) {
    let mut app = App::open(None, None).unwrap();
    let mut m = Mem { auth: true, ..Mem::default() };
    assert_eq!(app.enroll(&mut m, descriptor, Network::Mainnet, NOW)["result"], "ok");
    m.auth = false;
    (app, m)
}

fn reopen(m: &Mem) -> App {
    let (c, l) = m.last.as_ref().unwrap();
    App::open(Some(c), Some(l)).unwrap()
}

fn record(passed: bool, at: u64) -> Option<BackupRecord> {
    Some(BackupRecord { at, method: BackupMethod::SpareSigner, passed })
}

fn frames() -> Vec<String> {
    let ur = decode_single(SPARE_QR).unwrap();
    let mut enc = UrEncoder::new("crypto-account", &ur.cbor, 90).unwrap();
    (0..enc.seq_len()).map(|_| enc.next_part_qr()).collect()
}

#[test]
fn the_same_account_passes_and_is_recorded_without_an_unlock() {
    for d in [ACCOUNT, TAPROOT] {
        let (mut app, mut m) = enrolled(d);
        assert_eq!(app.view(NOW, NOW)["backup"], Value::Null);
        let r = app.backup_frame(&mut m, SPARE_QR, NOW + 5);
        assert_eq!(r["state"], "complete", "{r}");
        assert_eq!(r["passed"], true);
        assert_eq!(r["differences"], json!([]));
        assert_eq!(r["saved"], true);
        // The phone cannot see which device showed the QR, and says so.
        assert!(r["advice"].as_str().unwrap().contains("the phone cannot tell which device"));
        assert!(r["advice"].as_str().unwrap().contains("nobody else has a copy"));
        assert_eq!(app.backup, record(true, NOW + 5));
        let app = reopen(&m);
        assert_eq!(app.backup, record(true, NOW + 5));
        assert_eq!(
            app.view(NOW, NOW)["backup"],
            json!({"at": NOW + 5, "method": "spare_signer", "passed": true, "advice": r["advice"]})
        );
    }
}

/// The Account screen's scan of the same code (§4.1): every account it can
/// enroll, in the code's order, and the types of those it cannot.
#[test]
fn a_code_with_several_accounts_offers_each_and_names_the_rest() {
    let plain = |d: &str| d.replace('\'', "h");
    let mut app = App::open(None, None).unwrap();
    let want = json!({
        "state": "complete",
        "descriptors": [plain(ACCOUNT), plain(TAPROOT)],
        "unsupported": ["Legacy (BIP 44)", "Nested SegWit (BIP 49)"],
    });
    assert_eq!(app.enroll_frame(SPARE_QR), want);
    // Shown in parts, and with only an account version 1 does not support:
    // the scan completes, so that the screen can stop and say so.
    let parts = frames();
    for (i, f) in parts.iter().enumerate() {
        let r = app.enroll_frame(f);
        if i + 1 == parts.len() {
            assert_eq!(r, want);
        } else {
            assert_eq!(r["state"], "incomplete", "{r}");
        }
    }
    let r = app.enroll_frame(NESTED);
    assert_eq!(r, json!({"state": "complete", "descriptors": [], "unsupported": ["Nested SegWit (BIP 49)"]}));
}

#[test]
fn another_seed_fails_names_the_difference_and_is_recorded() {
    let (mut app, mut m) = enrolled(OTHER);
    let r = app.backup_frame(&mut m, SPARE_QR, NOW);
    assert_eq!(r["state"], "complete");
    assert_eq!(r["passed"], false);
    assert_eq!(
        r["differences"],
        json!([
            "Master fingerprint: the scanned account has 37b5eed4, the enrolled account 73c5da0a.",
            "Account key: the scanned account has a different key.",
        ])
    );
    let advice = r["advice"].as_str().unwrap();
    assert!(advice.contains("Keep your working signer and do not erase it"));
    assert_eq!(reopen(&m).backup, record(false, NOW));
}

#[test]
fn a_descriptor_shown_as_text_is_read_too() {
    // The text that enrolled the account, with and without BIP 389's suffix.
    let (mut app, mut m) = enrolled(OTHER);
    let ranged = OTHER.replace(')', "/<0;1>/*)");
    for text in [OTHER, &ranged] {
        assert_eq!(app.backup_frame(&mut m, text, NOW)["passed"], true, "{text}");
    }
    // A wrong checksum gives no result; another account fails.
    assert_eq!(app.backup_frame(&mut m, &format!("{OTHER}#aaaaaaaa"), NOW)["state"], "error");
    let two_lines = format!("{}\n{}", OTHER.replace(')', "/0/*)"), OTHER.replace(')', "/1/*)"));
    assert_eq!(app.backup_frame(&mut m, &two_lines, NOW)["passed"], true, "{two_lines}");
    // Nor does an unknown fingerprint, written as zeros, or a key with version
    // bytes Aegis does not know (NESTED's as `ypub`).
    let ypub = "sh(wpkh([37b5eed4/49'/0'/0']ypub6XigKNuynEwE6GiLmrSfVKCa4R5yJybnoJWjr5qsQVAGkPtHZeFUQMcAuBVnC8Qqu7tgXH92EGvqQvdW2XEwR7jsDhGnfRz5hUBcezhjqpL))";
    for text in [&OTHER.replace("73c5da0a", "00000000"), ypub] {
        assert_eq!(
            app.backup_frame(&mut m, text, NOW),
            json!({"state": "error", "error": "Aegis could not read an account from this code."}),
            "{text}"
        );
    }
    assert_eq!(app.backup, record(true, NOW));
    assert_eq!(app.backup_frame(&mut m, ACCOUNT, NOW)["passed"], false);
    // Enrollment itself still takes only the two supported types.
    for d in [LEGACY, NESTED] {
        assert!(parse_descriptor(d, Network::Mainnet).is_err());
    }
}

#[test]
fn an_unsupported_script_type_is_named_from_a_ur_and_from_text() {
    let (mut app, mut m) = enrolled(ACCOUNT);
    // The account vector's first two descriptors, each as its own
    // `crypto-output`: every one starts with CBOR tag 308 (d9 0134).
    let cbor = decode_single(SPARE_QR).unwrap().cbor;
    let at: Vec<usize> = (0..cbor.len()).filter(|&i| cbor[i..].starts_with(&[0xd9, 0x01, 0x34])).collect();
    let ur = |i: usize| encode_single("crypto-output", &cbor[at[i]..at[i + 1]]);
    for (frames, name, purpose) in [
        ([ur(0), LEGACY.to_string()], "Legacy (BIP 44)", 44),
        ([ur(1), NESTED.to_string()], "Nested SegWit (BIP 49)", 49),
    ] {
        for f in frames {
            let r = app.backup_frame(&mut m, &f, NOW);
            assert_eq!(
                r["differences"],
                json!([
                    format!("Script type: the scanned account is {name}, the enrolled one Native SegWit (BIP 84)."),
                    format!("Account path: the scanned account is at m/{purpose}'/0'/0', the enrolled one at m/84'/0'/0'."),
                    "Account key: the scanned account has a different key.",
                ]),
                "{r}"
            );
        }
    }
}

#[test]
fn the_closest_account_of_an_export_is_described() {
    let mut app = App::open(None, None).unwrap();
    let mut m = Mem { auth: true, ..Mem::default() };
    assert_eq!(app.enroll(&mut m, TEST_NET, Network::Signet, NOW)["result"], "ok");
    // The export's BIP 84 account is its third.
    assert_eq!(
        app.backup_frame(&mut m, SPARE_QR, NOW)["differences"],
        json!([
            "Network: the scanned account is for mainnet, the enrolled one for a test network.",
            "Account path: the scanned account is at m/84'/0'/0', the enrolled one at m/84'/1'/0'.",
            "Master fingerprint: the scanned account has 37b5eed4, the enrolled account 73c5da0a.",
            "Account key: the scanned account has a different key.",
        ])
    );
}

#[test]
fn every_difference_has_its_own_words() {
    let e = |d: &str| parse_descriptor(d, Network::Mainnet).unwrap();
    let say = |d, n| backup_difference(d, n, &e(ACCOUNT), &e(TAPROOT));
    assert!(say(Difference::Network, Network::Mainnet).contains("scanned account is for a test network"));
    assert!(say(Difference::Network, Network::Signet).contains("scanned account is for mainnet"));
    assert_eq!(
        say(Difference::ScriptType, Network::Mainnet),
        "Script type: the scanned account is Taproot (BIP 86), the enrolled one Native SegWit (BIP 84)."
    );
    assert_eq!(
        say(Difference::AccountPath, Network::Mainnet),
        "Account path: the scanned account is at m/86'/0'/0', the enrolled one at m/84'/0'/0'."
    );
}

#[test]
fn an_unfinished_scan_records_nothing_and_keeps_the_last_result() {
    let (mut app, mut m) = enrolled(ACCOUNT);
    let frames = frames();
    assert!(frames.len() > 2);
    let r = app.backup_frame(&mut m, &frames[0], NOW);
    assert_eq!(r, json!({"state": "incomplete", "received": 1, "expected": frames.len()}));
    assert_eq!(app.backup, None);
    app.backup_reset();
    // After a reset the first frame is needed again.
    for f in &frames[1..] {
        assert_eq!(app.backup_frame(&mut m, f, NOW)["state"], "incomplete");
    }
    assert_eq!(app.backup_frame(&mut m, &frames[0], NOW)["passed"], true);
    assert_eq!(app.backup, record(true, NOW));
    // A second check, left unfinished.
    assert_eq!(app.backup_frame(&mut m, &frames[0], NOW + 9)["state"], "incomplete");
    assert_eq!(app.backup, record(true, NOW));
    assert_eq!(reopen(&m).backup, record(true, NOW));
}

#[test]
fn words_seeds_and_private_keys_are_refused_and_not_repeated() {
    let (mut app, mut m) = enrolled(ACCOUNT);
    let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    // SeedQR: the same words as four-digit indices.
    let seed_qr = "000000000000000000000000000000000000000000000003";
    let secret = "oeadgdstaslplabghydrpfmkbggufgludprfgmaotpiecffltnlpqdenos";
    let seed_ur = format!("ur:crypto-seed/{secret}");
    let bip39_ur = format!("ur:crypto-bip39/{secret}");
    // A descriptor holding BIP 84's private account key, and words in one.
    let zprv = "wpkh([73c5da0a/84h/0h/0h]zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE)";
    let worded = "wpkh([73c5da0a/abandon/about]zpub)";
    for frame in [words, seed_qr, &seed_ur, &bip39_ur, PRIVATE_QR, zprv, worded] {
        let r = app.backup_frame(&mut m, frame, NOW);
        assert_eq!(r["state"], "error", "{frame}");
        let body = frame.rsplit('/').next().unwrap();
        assert!(!r.to_string().contains(body), "{r}");
        assert!(!r.to_string().contains("abandon"), "{r}");
    }
    assert_eq!(app.backup, None);
    assert_eq!(app.backup_frame(&mut m, SPARE_QR, NOW)["passed"], true);
}

#[test]
fn a_result_that_cannot_be_saved_is_still_shown() {
    let (mut app, mut m) = enrolled(ACCOUNT);
    app.backup_frame(&mut m, SPARE_QR, NOW);
    m.fail = true;
    let r = app.backup_frame(&mut m, SPARE_QR, NOW + 1);
    assert_eq!((&r["passed"], &r["saved"]), (&json!(true), &json!(false)));
    assert_eq!(app.backup, record(true, NOW));
}

#[test]
fn enrolling_another_account_clears_the_record_and_the_scan() {
    let (mut app, mut m) = enrolled(ACCOUNT);
    app.backup_frame(&mut m, SPARE_QR, NOW);
    // Refused without an unlock: the record stays with its account.
    assert_eq!(app.enroll(&mut m, OTHER, Network::Mainnet, NOW)["result"], "error");
    assert_eq!(app.backup, record(true, NOW));
    let frames = frames();
    app.backup_frame(&mut m, &frames[0], NOW);
    m.auth = true;
    assert_eq!(app.enroll(&mut m, OTHER, Network::Mainnet, NOW)["result"], "ok");
    assert_eq!(app.backup, None);
    assert_eq!(reopen(&m).backup, None);
    assert_eq!(app.backup_frame(&mut m, &frames[1], NOW)["received"], 1);
}

#[test]
fn the_check_and_the_card_need_an_enrolled_account() {
    let mut app = App::open(None, None).unwrap();
    let mut m = Mem::default();
    assert_eq!(app.backup_frame(&mut m, SPARE_QR, NOW)["state"], "error");
    assert_eq!(app.recovery_card()["result"], "error");
    assert!(m.last.is_none());
}

#[test]
fn the_card_is_the_enrolled_accounts() {
    let (app, _) = enrolled(OTHER);
    assert_eq!(
        app.recovery_card(),
        json!({"result": "ok", "card": "Aegis recovery card\n\
            Network: Bitcoin mainnet\n\
            Script type: Native SegWit, P2WPKH (BIP 84)\n\
            Account path: m/84'/0'/0'\n\
            Master fingerprint: 73c5da0a\n\
            First receive address: bc1q cr8t e4kr 609g cawu tmrz a0j4 xv80 jy8z 306f yu\n"})
    );
}

#[test]
fn a_ledger_from_before_the_check_opens_and_a_bad_record_does_not() {
    let (mut app, mut m) = enrolled(ACCOUNT);
    app.backup_frame(&mut m, SPARE_QR, NOW);
    let (c, l) = m.last.as_ref().unwrap();
    let ledger: Value = serde_json::from_slice(l).unwrap();
    let open = |v: &Value| App::open(Some(c), Some(v.to_string().as_bytes())).map(|a| a.backup);
    assert_eq!(open(&ledger), Ok(record(true, NOW)));
    let mut old = ledger.clone();
    old.as_object_mut().unwrap().remove("backup");
    assert_eq!(open(&old), Ok(None));
    for (k, v) in [("at", json!(-1)), ("method", json!("trust me")), ("passed", json!("yes"))] {
        let mut bad = ledger.clone();
        bad["backup"][k] = v;
        assert!(open(&bad).is_err(), "{k}");
        bad["backup"].as_object_mut().unwrap().remove(k);
        assert!(open(&bad).is_err(), "missing {k}");
    }
}

#[test]
fn the_record_and_the_addresses_given_out_are_kept_together() {
    // Both live in the ledger, and each write stores the other unchanged.
    let (mut app, mut m) = enrolled(ACCOUNT);
    assert_eq!(app.receive(&mut m, None, NOW)["index"], 0);
    for f in frames() {
        app.backup_frame(&mut m, &f, NOW);
    }
    let mut app = reopen(&m);
    assert_eq!(app.backup, record(true, NOW));
    assert_eq!(app.receive(&mut m, None, NOW)["index"], 1);
    let app = reopen(&m);
    assert_eq!((app.backup, app.state.given_out.len()), (record(true, NOW), 2));
}

// ---------------------------------------------------------------- Coldcard BBQr & two-line exports (#388)
//
// Published examples from Coldcard's descriptor documentation (fingerprint
// 0f056943). Separate /0/* and /1/* checksums (`zl0q84rp`, `nt2p6qne`) were
// recomputed independently with BIP 380's Python reference `descsum_create`.
//
// BBQr frames below were made with Python's `zlib` (`wbits = -10`) and
// `base64.b32encode`:
//
//     import zlib
//     from base64 import b32encode
//     b36 = lambda n: (chr(48 + n // 36) if n // 36 < 10 else chr(55 + n // 36)) + (
//         chr(48 + n % 36) if n % 36 < 10 else chr(55 + n % 36))
//     def frames(raw, enc, per, ftype="U"):
//         if enc == "H":
//             data, mod = raw.hex().upper(), 2
//         else:
//             if enc == "Z":
//                 z = zlib.compressobj(9, zlib.DEFLATED, -10)
//                 raw = z.compress(raw) + z.flush()
//             data, mod = b32encode(raw).decode().rstrip("="), 8
//         per -= per % mod
//         cs = [data[i:i + per] for i in range(0, len(data), per)]
//         return [f"B${enc}{ftype}{b36(len(cs))}{b36(i)}{c}" for i, c in enumerate(cs)]

const CC_WPKH: &str = "wpkh([0f056943/84h/0h/0h]xpub6CaWStGvcXqM8BH3Grg4Ae1SrRhXPN67Sr3HJoEZLmz51QaR9a7wSD5gRBVtTSH7mKsfoAEScB8jRPsWX1VBayBFYKUNwG7JqhWczbq4U99/<0;1>/*)#l07d6h6y";
const CC_WPKH_0: &str = "wpkh([0f056943/84h/0h/0h]xpub6CaWStGvcXqM8BH3Grg4Ae1SrRhXPN67Sr3HJoEZLmz51QaR9a7wSD5gRBVtTSH7mKsfoAEScB8jRPsWX1VBayBFYKUNwG7JqhWczbq4U99/0/*)#zl0q84rp";
const CC_WPKH_1: &str = "wpkh([0f056943/84h/0h/0h]xpub6CaWStGvcXqM8BH3Grg4Ae1SrRhXPN67Sr3HJoEZLmz51QaR9a7wSD5gRBVtTSH7mKsfoAEScB8jRPsWX1VBayBFYKUNwG7JqhWczbq4U99/1/*)#nt2p6qne";
const CC_SH_0: &str = "sh(wpkh([0f056943/49h/0h/999h]xpub6DDm8WzH5aAWChymztgky27UsxvetpdQaGRiPgt8crNFTuf8ZTUhKsugcTyYVWzHHrHUYp7pzD9zAbogN5k5ogPtmSuWyDSxTxQPxYUYHf1/0/*))#23qvw4f0";
const CC_SH_1: &str = "sh(wpkh([0f056943/49h/0h/999h]xpub6DDm8WzH5aAWChymztgky27UsxvetpdQaGRiPgt8crNFTuf8ZTUhKsugcTyYVWzHHrHUYp7pzD9zAbogN5k5ogPtmSuWyDSxTxQPxYUYHf1/1/*))#vjgf4czm";

const CC_WPKH_H_1: &[&str] = &[
    "B$HU010077706B68285B30663035363934332F3834682F30682F30685D7870756236436157537447766358714D38424833477267344165315372526858504E3637537233484A6F455A4C6D7A3531516152396137775344356752425674545348376D4B73666F4145536342386A525073575831564261794246594B554E7747374A716857637A6271345539392F3C303B313E2F2A29236C30376436683679",
];
const CC_WPKH_2_3: &[&str] = &[
    "B$2U0300O5YGW2BILMYGMMBVGY4TIMZPHA2GQLZQNAXTA2C5PBYHKYRWINQVOU3UI53GGWDRJU4EESBTI5ZGONCBMUYVG4SSNBMFATRWG5JXEM2I",
    "B$2U0301JJXUKWSMNV5DKMKRMFJDSYJXO5JUINLHKJBFM5CUKNEDO3KLONTG6QKFKNRUEODKKJIHGV2YGFLEEYLZIJDFSS2VJZ3UON2KOFUFOY32",
    "B$2U0302MJYTIVJZHEXTYMB3GE7C6KRJENWDAN3EGZUDM6I",
];
const CC_WPKH_Z_1: &[&str] = &[
    "B$ZU0100CXBNWCUCGAAABUEP5GSXU4KD3UOELYGKCQW3CLJPCU62RJNDCKXWL6XV2HQ7JVKTJQXSAAZKEKFCY2MKSDAP75K3XUJ3JDSD32MZ6NFK64NLKZFTZEK72DTZYNCOJOII6NDLN3GSHDXYUUMFQ6MJCGHXPSR6NDAG3WIVXODQ3KWNIDM6KLW4DPBWRRQEBY4BNZHY537WE23GWENGMNJCWPRB2IJCZYCKTLHSML4AN5EKBYIH",
];
const CC_TWO_H_3: &[&str] = &[
    "B$HU030077706B68285B30663035363934332F3834682F30682F30685D7870756236436157537447766358714D38424833477267344165315372526858504E3637537233484A6F455A4C6D7A3531516152396137775344356752425674545348376D4B73666F4145536342386A525073575831564261794246594B55",
    "B$HU03014E7747374A716857637A6271345539392F302F2A29237A6C3071383472700A77706B68285B30663035363934332F3834682F30682F30685D7870756236436157537447766358714D38424833477267344165315372526858504E3637537233484A6F455A4C6D7A3531516152396137775344356752425674",
    "B$HU0302545348376D4B73666F4145536342386A525073575831564261794246594B554E7747374A716857637A6271345539392F312F2A29236E74327036716E65",
];
const CC_TWO_2_1: &[&str] = &[
    "B$2U0100O5YGW2BILMYGMMBVGY4TIMZPHA2GQLZQNAXTA2C5PBYHKYRWINQVOU3UI53GGWDRJU4EESBTI5ZGONCBMUYVG4SSNBMFATRWG5JXEM2IJJXUKWSMNV5DKMKRMFJDSYJXO5JUINLHKJBFM5CUKNEDO3KLONTG6QKFKNRUEODKKJIHGV2YGFLEEYLZIJDFSS2VJZ3UON2KOFUFOY32MJYTIVJZHEXTALZKFERXU3BQOE4DI4TQBJ3XA23IFBNTAZRQGU3DSNBTF44DI2BPGBUC6MDILV4HA5LCGZBWCV2TORDXMY2YOFGTQQSIGNDXEZZUIFSTCU3SKJUFQUCOGY3VG4RTJBFG6RK2JRWXUNJRKFQVEOLBG53VGRBVM5JEEVTUKRJUQN3NJNZWM32BIVJWGQRYNJJFA42XLAYVMQTBPFBEMWKLKVHHORZXJJYWQV3DPJRHCNCVHE4S6MJPFIUSG3TUGJYDM4LOMU",
];
const CC_TWO_Z_3: &[&str] = &[
    "B$ZU0300ZXHESDUCGAAABQF337YKEXTIUUWD2USFBAUMCVQWGUPIBMCEMUU2AKFPG76MEZA6GBB7GKAWK6IACSOGJAKFIVAIMBZPWNFP",
    "B$ZU0301LDPEIAPLRV3RF4UDJJGNC2DTUSSZBNNUBBOUOVSYFONFNLK763SSRQLDIRY2IDDMFPSZJ6H5RGMUU2LXLGW6SLBB5KO3UXIQ",
    "B$ZU0302IKPUIX5SHPNZ4MYYRLCYWIAZMOHDZDAFECWJN47RBG4IVWTGG36EWC2OVWVF6NZSV7JB6",
];
const CC_SH_Z_2: &[&str] = &[
    "B$ZU0200ZXHM2CUCGAAABYD3V7ISLO3M7252GJBFASROSEULBZVG2KYRS7ZWP3XJROPKEB7Y4AJWYM7TQZW25ECA3NAZMCJMYQAGIABBYRXJFD4VCMCK3F5L2AXP27GHSZLA3NCZBQLQWOJ5AZ7E7SWD5EM5HQNL7NUJ7DOE",
    "B$ZU0201XNSJQHOFJDVWYKOOL4L7MIJOXDFVLAEUL52TJMQ3XOR7DUFGMO7AJKOMMQJMWAQXEHIQCBC3JVNRXZT3TIWQEV7CV5ZPULZXXUULC2WVPYAA",
];
const NON_UTF8_2_1: &str = "B$2U0100777IBAI";
const JSON_J_H_1: &str = "B$HJ01007B22786670223A223046303536393433227D";
const PSBT_P_H_2: &[&str] = &[
    "B$HP020070736274FF01000A0200",
    "B$HP02010000000000000000",
];
const WORDS_U_Z_1: &str = "B$ZU0100JNGEVTCLZHHVGSFEHKOV6WQCAA";
const SEEDQR_U_H_1: &str = "B$HU0100303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303033";
const ZPRV_U_2_1: &str = "B$2U0100O5YGW2BILM3TGYZVMRQTAYJPHA2GQLZQNAXTA2C5PJYHE5SBMRDTI2KULBLUE32BKJ4GW232JZYE42BYOI3FCYLHGNUXEUKCHBIHURKNNNAUMZKUKJMHQSDQMJDDS6RUKFTUK5SCKJWWM5TRK53EO4BUGJ2DIMTOOZTUO4COM5MVGSSBHFUWKZTNGF4VSTS2JNCW2N32GZYVKV2DOJXVGULOIUUQ";

#[test]
fn coldcard_published_exports_pass_or_describe_differences_as_text_and_bbqr() {
    let (mut app, mut m) = enrolled(CC_WPKH);

    // Combined `<0;1>/*` export as BBQr (`H`, `2` multi-frame, `Z`, and trimmed).
    for series in [CC_WPKH_H_1, CC_WPKH_2_3, CC_WPKH_Z_1] {
        for (i, &f) in series.iter().enumerate() {
            let padded = format!("  {f}\n");
            let r = app.backup_frame(&mut m, &padded, NOW + 1);
            if i + 1 < series.len() {
                assert_eq!(
                    r,
                    json!({"state": "incomplete", "received": i + 1, "expected": series.len()})
                );
            } else {
                assert_eq!(r["passed"], true, "{r}");
            }
        }
    }

    // Two-line form (`zl0q84rp` for `/0/*`, `nt2p6qne` for `/1/*`) as plain text:
    // both orders, `\n` and `\r\n`, with and without a trailing line end.
    for plain in [
        format!("{CC_WPKH_0}\n{CC_WPKH_1}"),
        format!("{CC_WPKH_0}\n{CC_WPKH_1}\n"),
        format!("{CC_WPKH_1}\r\n{CC_WPKH_0}"),
        format!("{CC_WPKH_1}\r\n{CC_WPKH_0}\r\n"),
    ] {
        let r = app.backup_frame(&mut m, &plain, NOW + 2);
        assert_eq!(r["passed"], true, "{plain}: {r}");
    }

    // Same two-line form as BBQr (`H` 3-frame, `2` 1-frame, `Z` 3-frame out of order).
    for series in [CC_TWO_H_3, CC_TWO_2_1] {
        for &f in &series[..series.len() - 1] {
            assert_eq!(app.backup_frame(&mut m, f, NOW + 3)["state"], "incomplete");
        }
        assert_eq!(
            app.backup_frame(&mut m, series[series.len() - 1], NOW + 3)["passed"],
            true
        );
    }
    assert_eq!(
        app.backup_frame(&mut m, CC_TWO_Z_3[2], NOW + 4),
        json!({"state": "incomplete", "received": 1, "expected": 3})
    );
    assert_eq!(
        app.backup_frame(&mut m, CC_TWO_Z_3[0], NOW + 4),
        json!({"state": "incomplete", "received": 2, "expected": 3})
    );
    assert_eq!(app.backup_frame(&mut m, CC_TWO_Z_3[1], NOW + 4)["passed"], true);

    // Published `sh(wpkh(...))` pair for account 999: read as plain text and as
    // BBQr, fails against account 0, and names script type, path and key.
    let expected_diffs = json!([
        "Script type: the scanned account is Nested SegWit (BIP 49), the enrolled one Native SegWit (BIP 84).",
        "Account path: the scanned account is at m/49'/0'/999', the enrolled one at m/84'/0'/0'.",
        "Account key: the scanned account has a different key.",
    ]);
    let sh_plain = format!("{CC_SH_0}\n{CC_SH_1}\n");
    let r_plain = app.backup_frame(&mut m, &sh_plain, NOW + 5);
    assert_eq!(r_plain["passed"], false);
    assert_eq!(r_plain["differences"], expected_diffs);

    assert_eq!(app.backup_frame(&mut m, CC_SH_Z_2[1], NOW + 6)["state"], "incomplete");
    let r_bbqr = app.backup_frame(&mut m, CC_SH_Z_2[0], NOW + 6);
    assert_eq!(r_bbqr["passed"], false);
    assert_eq!(r_bbqr["differences"], expected_diffs);
}

#[test]
fn two_line_and_enrollment_refusals_give_could_not_read_and_record_nothing() {
    let (mut app, mut m) = enrolled(CC_WPKH);
    let unread = json!({"state": "error", "error": "Aegis could not read an account from this code."});

    // Enrollment still takes one line only, and refuses a single `/1/*` line.
    let valid_two = format!("{CC_WPKH_0}\n{CC_WPKH_1}");
    assert!(parse_descriptor(&valid_two, Network::Mainnet).is_err());
    assert!(parse_descriptor(CC_WPKH_1, Network::Mainnet).is_err());

    let diff_key_1 = format!("{}/1/*)", &OTHER[..OTHER.len() - 1]);
    let diff_fp_1 = CC_WPKH_1
        .split_once('#')
        .unwrap()
        .0
        .replace("0f056943", "37b5eed4");
    let diff_path_1 = CC_WPKH_1
        .split_once('#')
        .unwrap()
        .0
        .replace("84h/0h/0h", "84h/0h/1h");
    let diff_script_1 = format!("{}/1/*)", &TAPROOT[..TAPROOT.len() - 1]);
    let bad_sum_1 = format!("{}#zl0q84rp", CC_WPKH_1.split_once('#').unwrap().0);
    let no_sum_0 = CC_WPKH_0.split_once('#').unwrap().0;

    for bad in [
        // Single `/1/*` line alone stays refused.
        CC_WPKH_1.to_string(),
        // Two `/0/*` lines and two `/1/*` lines.
        format!("{CC_WPKH_0}\n{CC_WPKH_0}"),
        format!("{CC_WPKH_1}\n{CC_WPKH_1}"),
        // `<0;1>/*` paired with `/1/*`.
        format!("{CC_WPKH}\n{CC_WPKH_1}"),
        // Three lines, blank middle line, or extra trailing blank line.
        format!("{CC_WPKH_0}\n{CC_WPKH_1}\n{CC_WPKH_0}"),
        format!("{CC_WPKH_0}\n\n{CC_WPKH_1}"),
        format!("{CC_WPKH_0}\n{CC_WPKH_1}\n\n"),
        // Bare `\r` line separator or trailing bare `\r`.
        format!("{CC_WPKH_0}\r{CC_WPKH_1}"),
        format!("{CC_WPKH_0}\n{CC_WPKH_1}\r"),
        // Different keys, fingerprints, paths, or script types across the two lines.
        format!("{no_sum_0}\n{diff_key_1}"),
        format!("{no_sum_0}\n{diff_fp_1}"),
        format!("{no_sum_0}\n{diff_path_1}"),
        format!("{no_sum_0}\n{diff_script_1}"),
        // Only the key, then only the script type, differs.
        format!("{no_sum_0}\n{}", diff_key_1.replace("73c5da0a", "0f056943")),
        format!("{no_sum_0}\n{}", CC_WPKH_1.split_once('#').unwrap().0.replace("wpkh(", "tr(")),
        // One wrong checksum (second line carries first line's checksum).
        format!("{CC_WPKH_0}\n{bad_sum_1}"),
    ] {
        assert_eq!(app.backup_frame(&mut m, &bad, NOW), unread, "{bad}");
        // Same malformed payload inside BBQr `U` also gives `unread` and drops the scan.
        let bbqr_frames = aegis_qr::bbqr::split(
            bad.as_bytes(),
            aegis_qr::bbqr::FileType::Text,
            aegis_qr::bbqr::Encoding::Hex,
            120,
        )
        .unwrap();
        for f in &bbqr_frames[..bbqr_frames.len() - 1] {
            assert_eq!(app.backup_frame(&mut m, f, NOW)["state"], "incomplete");
        }
        assert_eq!(
            app.backup_frame(&mut m, bbqr_frames.last().unwrap(), NOW),
            unread,
            "BBQr: {bad}"
        );
    }
    assert_eq!(app.backup, None);
}

#[test]
fn bbqr_non_utf8_wrong_file_types_secrets_and_payment_scanner_isolation() {
    let (mut app, mut m) = enrolled(CC_WPKH);

    // Bytes that aren't UTF-8 inside a `U` series.
    assert_eq!(
        app.backup_frame(&mut m, NON_UTF8_2_1, NOW),
        json!({"state": "error", "error": "Aegis could not read an account from this code."})
    );

    // The unreadable series is gone: the next one is read without a reset.
    assert_eq!(app.backup_frame(&mut m, CC_TWO_2_1[0], NOW)["passed"], true);
    app.backup = None;

    // A `J` series and a payment PSBT series (BBQr `P` and UR `crypto-psbt`) sent to backup_frame.
    let psbt_ur = aegis_qr::ur::encode_single(
        "crypto-psbt",
        &aegis_qr::cbor::encode_bytes(b"psbt\xff\x01\x00"),
    );
    for f in [JSON_J_H_1, PSBT_P_H_2[0], PSBT_P_H_2[1], &psbt_ur] {
        assert_eq!(app.backup_frame(&mut m, f, NOW)["state"], "error", "{f}");
    }

    // Seed words, a SeedQR, and a private key inside a BBQr `U` series are refused
    // without repeating the secret text in the error.
    for f in [WORDS_U_Z_1, SEEDQR_U_H_1, ZPRV_U_2_1] {
        let r = app.backup_frame(&mut m, f, NOW);
        assert_eq!(r["state"], "error", "{f}");
        let s = r.to_string();
        for leaked in ["abandon", "00000003", "zprv", "73c5da0a"] {
            assert!(!s.contains(leaked), "leaked {leaked} in {s}");
        }
    }
    assert_eq!(app.backup, None);

    // A `U` series sent to `Scanner` is refused on the first frame.
    let mut payment_scanner = aegis_qr::Scanner::new();
    assert_eq!(
        payment_scanner.receive(CC_TWO_H_3[0]),
        Err(aegis_qr::ScanError::Bbqr(
            aegis_qr::bbqr::BbqrError::UnsupportedFileType
        ))
    );

    // A text decoder resets itself on an unreadable finished `Z` series and still accepts `U`.
    let mut td = aegis_qr::bbqr::BbqrDecoder::for_text();
    assert_eq!(
        td.receive("B$ZU0100777Q"),
        Err(aegis_qr::bbqr::BbqrError::Inflate)
    );
    assert_eq!(
        td.receive(PSBT_P_H_2[0]),
        Err(aegis_qr::bbqr::BbqrError::UnsupportedFileType)
    );
    td.receive(CC_WPKH_Z_1[0]).unwrap();
    assert_eq!(
        td.result().unwrap(),
        &(aegis_qr::bbqr::FileType::Text, CC_WPKH.as_bytes().to_vec())
    );
}

#[test]
fn switching_formats_mismatch_reset_and_unfinished_bbqr_scan_keep_last_result() {
    let (mut app, mut m) = enrolled(CC_WPKH);
    let ur_frames = frames();
    assert!(ur_frames.len() > 2);

    // Record an initial pass so we can check unfinished scans leave it untouched.
    assert_eq!(app.backup_frame(&mut m, CC_WPKH, NOW)["passed"], true);
    assert_eq!(app.backup, record(true, NOW));

    // Unfinished BBQr scan leaves the last recorded result alone (in memory and on disk).
    assert_eq!(
        app.backup_frame(&mut m, CC_TWO_H_3[0], NOW + 10),
        json!({"state": "incomplete", "received": 1, "expected": 3})
    );
    assert_eq!(app.backup, record(true, NOW));
    assert_eq!(reopen(&m).backup, record(true, NOW));

    // Switching from BBQr to `ur:` halfway drops the unfinished BBQr scan,
    // and switching back from `ur:` to BBQr drops the unfinished `ur:` scan.
    assert_eq!(
        app.backup_frame(&mut m, &ur_frames[0], NOW + 11),
        json!({"state": "incomplete", "received": 1, "expected": ur_frames.len()})
    );
    assert_eq!(
        app.backup_frame(&mut m, CC_TWO_H_3[1], NOW + 12),
        json!({"state": "incomplete", "received": 1, "expected": 3})
    );
    assert_eq!(
        app.backup_frame(&mut m, &ur_frames[1], NOW + 13),
        json!({"state": "incomplete", "received": 1, "expected": ur_frames.len()})
    );

    // Plain-QR frame also drops an unfinished BBQr scan.
    assert_eq!(app.backup_frame(&mut m, CC_TWO_H_3[0], NOW + 14)["received"], 1);
    assert_eq!(app.backup_frame(&mut m, "not a descriptor", NOW + 14)["state"], "error");
    assert_eq!(app.backup_frame(&mut m, CC_TWO_H_3[1], NOW + 14)["received"], 1);

    // `BbqrError::Mismatch` drops the unfinished BBQr text scan.
    app.backup_reset();
    assert_eq!(app.backup_frame(&mut m, CC_TWO_H_3[0], NOW + 15)["received"], 1);
    assert_eq!(app.backup_frame(&mut m, CC_WPKH_2_3[1], NOW + 15)["state"], "error");
    assert_eq!(app.backup_frame(&mut m, CC_TWO_H_3[1], NOW + 15)["received"], 1);

    // `backup_reset` and `enroll` clear an unfinished BBQr text scan.
    app.backup_reset();
    assert_eq!(app.backup_frame(&mut m, CC_TWO_H_3[1], NOW + 16)["received"], 1);
    m.auth = true;
    assert_eq!(app.enroll(&mut m, OTHER, Network::Mainnet, NOW + 17)["result"], "ok");
    assert_eq!(app.backup, None);
    assert_eq!(app.backup_frame(&mut m, CC_TWO_H_3[2], NOW + 18)["received"], 1);
}

#[test]
fn blank_lines_around_one_descriptor_are_ignored() {
    let (mut app, mut m) = enrolled(CC_WPKH);
    for text in [format!("{CC_WPKH}\n\n"), format!("\n{CC_WPKH}"), format!("{CC_WPKH}\r\n\r\n")] {
        assert_eq!(app.backup_frame(&mut m, &text, NOW)["passed"], true, "{text:?}");
    }
}
