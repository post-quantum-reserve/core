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
    // Nor does an unknown fingerprint, written as zeros, a key with version
    // bytes Aegis does not know (NESTED's as `ypub`), or two lines of text.
    let ypub = "sh(wpkh([37b5eed4/49'/0'/0']ypub6XigKNuynEwE6GiLmrSfVKCa4R5yJybnoJWjr5qsQVAGkPtHZeFUQMcAuBVnC8Qqu7tgXH92EGvqQvdW2XEwR7jsDhGnfRz5hUBcezhjqpL))";
    let two_lines = format!("{}\n{}", OTHER.replace(')', "/0/*)"), OTHER.replace(')', "/1/*)"));
    for text in [&OTHER.replace("73c5da0a", "00000000"), ypub, &two_lines] {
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
