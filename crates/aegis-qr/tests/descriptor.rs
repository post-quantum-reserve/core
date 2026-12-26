//! Every way of writing one account that §4.1 accepts or refuses. The app
//! (`aegis-jni`) and the command line (`aegis-cli`) run the same cases through
//! their own entry points, so the three cannot drift apart (#686, F-13).

use aegis_check::address::Network;
use aegis_check::rules::ScriptKind;
use aegis_qr::descriptor::{read_account, read_line, supported, Branches, DescriptorError as E};
use serde_json::Value;

const ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";

fn receive() -> String {
    format!("wpkh([73c5da0a/84h/0h/0h]{ZPUB}/0/*)")
}

fn change() -> String {
    receive().replace("/0/*", "/1/*")
}

#[test]
fn accounts_are_accepted_or_refused_as_the_specification_says() {
    let v: Value = serde_json::from_str(include_str!("data/descriptors.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 30);
    for c in cases {
        let n = match c["network"].as_str().unwrap() {
            "mainnet" => Network::Mainnet,
            "regtest" => Network::Regtest,
            other => panic!("{other}"),
        };
        let r =
            read_account(c["text"].as_str().unwrap()).and_then(|e| supported(&e, n).map(|()| e));
        assert_eq!(
            r.is_ok(),
            c["accepted"].as_bool().unwrap(),
            "{}: {r:?}",
            c["name"]
        );
        if let Ok(e) = r {
            let tr = c["text"].as_str().unwrap().contains("tr(");
            let (kind, purpose) = match tr {
                true => (ScriptKind::P2tr, 86),
                false => (ScriptKind::P2wpkh, 84),
            };
            let coin = u32::from(n != Network::Mainnet);
            assert_eq!(e.kind, kind, "{}", c["name"]);
            assert_eq!(e.fingerprint, [0x73, 0xc5, 0xda, 0x0a], "{}", c["name"]);
            let h = 0x8000_0000;
            assert_eq!(e.account_path, [purpose + h, coin + h, h], "{}", c["name"]);
        }
    }
}

#[test]
fn two_lines_make_one_account_only_as_a_pair() {
    let (r, c) = (receive(), change());
    let whole = read_account(&r.replace("/0/*", "")).unwrap();
    for text in [
        format!("{r}\n{c}"),
        format!("{c}\r\n{r}\r\n"),
        format!("\n{}\n", r.replace("/0/*", "/<0;1>/*")),
    ] {
        assert_eq!(read_account(&text).as_ref(), Ok(&whole), "{text:?}");
    }
    let other = c.replace("73c5da0a", "73c5da0b");
    assert_eq!(read_account(&format!("{r}\n{r}")), Err(E::NotAPair));
    assert_eq!(read_account(&format!("{r}\n{other}")), Err(E::TwoAccounts));
    assert_eq!(read_account(&format!("{r}\n{c}\n{r}")), Err(E::Lines));
    let unknown = format!("{r}\n{c}").replace("73c5da0a", "00000000");
    assert_eq!(read_account(&unknown), Err(E::UnknownFingerprint));
}

#[test]
fn each_refusal_names_its_reason() {
    let line = |text: &str| read_account(text).unwrap_err();
    assert_eq!(line(&receive()), E::ReceiveOnly);
    assert_eq!(line(&change()), E::ChangeOnly);
    assert_eq!(
        line(
            &receive()
                .replace("73c5da0a", "00000000")
                .replace("/0/*", "")
        ),
        E::UnknownFingerprint
    );
    assert_eq!(
        line(
            &receive()
                .replace("wpkh(", "tr(")
                .replace("/0/*", "")
                .replace("84h", "86h")
        ),
        E::KeyType
    );
    // `read_line` alone only says what is there.
    assert!(matches!(read_line(&receive()), Ok((_, Branches::Receive))));
    // No message repeats what was read: it could be a private key.
    let secret = "wpkh([73c5da0a/84h/0h/0h]xprvSECRET)";
    assert!(!line(secret).to_string().contains("SECRET"));
}
