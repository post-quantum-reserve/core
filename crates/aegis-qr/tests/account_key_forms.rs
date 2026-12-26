//! Spec-derived CBOR boundary and refusal tests for `aegis_qr::account`
//! covering reader branches missed by mutation testing:
//!
//! * 2-step BIP 44 origin network inference and non-Bitcoin SLIP-44 rejection
//!   in `bip44_coin_network_from_path` (`n - 1 = 1`, `n = 2`, `n + 1 = 3` steps);
//! * `crypto-address` (`#6.307`) and v2 `address` (`#6.40307`) consumption and
//!   map-bound checks (`count = 0..=4`, keys `1..=4`, malformed field types)
//!   inside `consume_v1_key_exp`;
//! * BCR-2023-010 `output-descriptor` and §4.1 enrollment boundaries in
//!   `read_v2_output_descriptor` and `build_enrolled_descriptor`.
//!
//! Sources of expected values (no value comes from `aegis-qr`'s own output):
//! * **BIP 32 Test Vector 1** (`000102030405060708090a0b0c0d0e0f`): master key
//!   fingerprint `3442193e`, master `HASH160`
//!   `3442193e1bb70916e914552172cd4e2dbc9df811`, and child extended public keys
//!   at `m/84'`, `m/84'/0'`, `m/84'/1'`, `m/44'/1'`, `m/48'/1'`, `m/49'/1'`,
//!   `m/86'/1'`, and `m/84'/1'/0'`, computed independently in Python from the
//!   BIP 32 HMAC-SHA512 / secp256k1 CKD specification (cross-checked against
//!   BIP 32 Test Vector 1's published `m` and `m/0'` `xpub` strings).
//! * **BCR-2020-015 / BCR-2023-019 official account vector** (seed
//!   `shield group erode awake lock sausage cash glare wave crew flame glove`):
//!   master fingerprint `37b5eed4` and BIP 84 descriptor
//!   `wpkh([37b5eed4/84'/0'/0']xpub6BkU445MSEBXbPjD3g2c2ch6mn8yy1SXXQUM7EwjgYiq6Wt1NDwDZ45npqWcV8uQC5oi2gHuVukoCoZZyT4HKq8EpotPMqGqxdZRuapCQ23)`.
//! * **BIP 380** descriptor checksum specification (cross-checked against the
//!   published `raw(deadbeef)#89f8spxm` vector): `wpkh(@0)#zwxyzmuc`,
//!   `pk(@0)#nn3klcel`, `wsh(multi(1,@0))#ndnuh6q7`.
//! * **BCR-2020-007**, **BCR-2020-010**, **BCR-2023-010**, and **BIP 44** CDDL
//!   and path rules.

use aegis_qr::account::{
    decode_account_ur, decode_hdkey_ur, decode_single_account, decode_single_hdkey, AccountError,
    AccountProgress, AccountScanner, AccountScript, CoinNetwork, HdKey,
};
use aegis_qr::cbor::{
    write_array_head, write_bool, write_bytes, write_map_head, write_tag, write_text, write_uint,
    CborError,
};
use aegis_qr::text::hex_decode;
use aegis_qr::ur::{self, Ur, UrEncoder};

/// BIP 32 Test Vector 1 master fingerprint (`HASH160(pubkey(m))[0..4]`).
const BIP32_TV1_MASTER_FP: u32 = 0x3442_193e;

/// BIP 32 Test Vector 1 20-byte master public key `HASH160`.
const BIP32_TV1_MASTER_HASH160_HEX: &str = "3442193e1bb70916e914552172cd4e2dbc9df811";

/// BCR-2020-015 / BCR-2023-019 official vector master fingerprint (`37b5eed4`).
const BCR_OFFICIAL_MASTER_FP: u32 = 0x37b5_eed4;

/// BCR-2020-015 / BCR-2023-019 official BIP 84 `m/84'/0'/0'` account key fields,
/// unpacked from the published `xpub6BkU445M...` in BCR-2020-015.
const BCR_BIP84_PUBKEY_HEX: &str =
    "03fd433450b6924b4f7efdd5d1ed017d364be95ab2b592dc8bddb3b00c1c24f63f";
const BCR_BIP84_CHAIN_CODE_HEX: &str =
    "72ede7334d5acf91c6fda622c205199c595a31f9218ed30792d301d5ee9e3a88";
const BCR_BIP84_PARENT_FP: u32 = 0x0d5d_e1d7;
const BCR_BIP84_EXPECTED_DESCRIPTOR: &str =
    "wpkh([37b5eed4/84'/0'/0']xpub6BkU445MSEBXbPjD3g2c2ch6mn8yy1SXXQUM7EwjgYiq6Wt1NDwDZ45npqWcV8uQC5oi2gHuVukoCoZZyT4HKq8EpotPMqGqxdZRuapCQ23)";

/// Build canonical untagged `crypto-hdkey` CBOR map by hand for an origin path.
fn build_hdkey_cbor(
    pubkey_hex: &str,
    chain_code_hex: &str,
    use_info_cbor: Option<&[u8]>,
    steps: &[(u32, bool)],
    source_fp: Option<u32>,
    explicit_depth: Option<u8>,
    parent_fp: Option<u32>,
) -> Vec<u8> {
    let pubkey = hex_decode(pubkey_hex).expect("valid 33-byte compressed pubkey hex");
    let cc = hex_decode(chain_code_hex).expect("valid 32-byte chain code hex");
    assert_eq!(pubkey.len(), 33);
    assert_eq!(cc.len(), 32);

    let map_len = 3u64 + u64::from(use_info_cbor.is_some()) + u64::from(parent_fp.is_some());
    let mut out = Vec::new();
    write_map_head(&mut out, map_len);

    // Key 3: key-data (33-byte SEC1 compressed public key).
    write_uint(&mut out, 3);
    write_bytes(&mut out, &pubkey);

    // Key 4: chain-code (32 bytes).
    write_uint(&mut out, 4);
    write_bytes(&mut out, &cc);

    // Key 5: optional use-info (#6.305 / #6.40305).
    if let Some(ui) = use_info_cbor {
        write_uint(&mut out, 5);
        out.extend_from_slice(ui);
    }

    // Key 6: origin (#6.304 crypto-keypath).
    write_uint(&mut out, 6);
    write_tag(&mut out, 304);
    let kp_len = 1u64 + u64::from(source_fp.is_some()) + u64::from(explicit_depth.is_some());
    write_map_head(&mut out, kp_len);
    write_uint(&mut out, 1);
    write_array_head(&mut out, (steps.len() * 2) as u64);
    for &(idx, hardened) in steps {
        write_uint(&mut out, u64::from(idx));
        write_bool(&mut out, hardened);
    }
    if let Some(sfp) = source_fp {
        write_uint(&mut out, 2);
        write_uint(&mut out, u64::from(sfp));
    }
    if let Some(d) = explicit_depth {
        write_uint(&mut out, 3);
        write_uint(&mut out, u64::from(d));
    }

    // Key 8: optional parent-fingerprint.
    if let Some(pfp) = parent_fp {
        write_uint(&mut out, 8);
        write_uint(&mut out, u64::from(pfp));
    }
    out
}

fn encode_coininfo(tag: u64, coin_type: Option<u64>, network: Option<u64>) -> Vec<u8> {
    let mut out = Vec::new();
    write_tag(&mut out, tag);
    write_map_head(
        &mut out,
        u64::from(coin_type.is_some()) + u64::from(network.is_some()),
    );
    if let Some(ct) = coin_type {
        write_uint(&mut out, 1);
        write_uint(&mut out, ct);
    }
    if let Some(net) = network {
        write_uint(&mut out, 2);
        write_uint(&mut out, net);
    }
    out
}

/// Build the published BCR-2020-015 `m/84'/0'/0'` `crypto-hdkey` CBOR map.
fn bcr_official_bip84_hdkey_cbor(include_source_fp: bool) -> Vec<u8> {
    build_hdkey_cbor(
        BCR_BIP84_PUBKEY_HEX,
        BCR_BIP84_CHAIN_CODE_HEX,
        None,
        &[(84, true), (0, true), (0, true)],
        if include_source_fp {
            Some(BCR_OFFICIAL_MASTER_FP)
        } else {
            None
        },
        Some(3),
        Some(BCR_BIP84_PARENT_FP),
    )
}

#[test]
fn bip44_coin_network_inference_covers_depth_1_2_and_3_boundaries() {
    // Depth n - 1 = 1 (`m/84'` from BIP 32 Test Vector 1 seed):
    // Only one step is present, so `bip44_coin_network_from_path` cannot read a coin_type step.
    // Without `use-info`, network defaults to Mainnet (`xpub`); with `use-info.network = 1`
    // (BCR-2020-007 `btc-testnet`), network is Testnet (`tpub`) without conflict.
    let m_84h_pub = "03a69e4c43c4df5986ff0800a674b95f43ce6cc1c02988e3512b63c91b634e94c4";
    let m_84h_cc = "e0bf58f1ffb0fb4640a0af3c163c09dadf5cd57aad33e42c006207ecd725234c";
    let expected_m_84h_xpub =
        "xpub68Gmy5Edvgif87MQL48rymUgBUe6bQvFcDiQeYwmoW5R4aCSLwG57bP5inQifckdPWJxcm35i3qWqropewLPL7vsbxss7S9eSybTci7a3Uo";
    let expected_m_84h_tpub =
        "tpubD8eQVK4Kdxg7PuYFnF7xBgp3WbjkaoRK9rJi16zv9QqJors9RA7AG33uxpVWC7hsBQqsELYxF9fZY3JS3oBdDZPAfZdAnxot2wBsNgQVU83";

    let cbor_1step_default = build_hdkey_cbor(
        m_84h_pub,
        m_84h_cc,
        None,
        &[(84, true)],
        Some(BIP32_TV1_MASTER_FP),
        Some(1),
        Some(BIP32_TV1_MASTER_FP),
    );
    let hd_1step = decode_single_hdkey(&ur::encode_single("hdkey", &cbor_1step_default))
        .expect("valid 1-step BIP32 TV1 m/84' hdkey");
    assert_eq!(hd_1step.network, CoinNetwork::Mainnet);
    assert_eq!(hd_1step.to_xpub().as_deref(), Ok(expected_m_84h_xpub));

    let testnet_ui = encode_coininfo(305, None, Some(1));
    let cbor_1step_testnet = build_hdkey_cbor(
        m_84h_pub,
        m_84h_cc,
        Some(&testnet_ui),
        &[(84, true)],
        Some(BIP32_TV1_MASTER_FP),
        Some(1),
        Some(BIP32_TV1_MASTER_FP),
    );
    let hd_1step_test =
        decode_single_hdkey(&ur::encode_single("crypto-hdkey", &cbor_1step_testnet))
            .expect("valid 1-step m/84' with testnet use-info");
    assert_eq!(hd_1step_test.network, CoinNetwork::Testnet);
    assert_eq!(hd_1step_test.to_xpub().as_deref(), Ok(expected_m_84h_tpub));

    // Depth n = 2 (`m/purpose'/coin'` from BIP 32 Test Vector 1 seed):
    // Per BIP 44 (`m / purpose' / coin_type' / account' / change / address_index`), the second
    // hardened component already names the coin network (`0'` = Bitcoin Mainnet, `1'` = Testnet).
    // All five recognized purposes (44, 48, 49, 84, 86) must infer `CoinNetwork::Testnet` at
    // exact path length 2 even when `use-info` is omitted.
    let two_step_testnet_vectors: &[(u32, &str, &str, u32, &str)] = &[
        (
            44,
            "036d5d00e7cb8c8a46fa6b901cce2000e0bfcf393fa1ef62003e17f85fe12ea1d5",
            "91d11f2a83ca9769fb8912cd93a2bd21a97eac5913189aa8c72b948d7916ddcf",
            0xdfe7_08da,
            "tpubDBniRdE6LfcDw33DxZHePjQNjqGnocz5hFBVVGG8qemugynS8cEh2mmZpzYrApNPTDx8yLkgCq8MGuY15rKEvnDhzhHKgFDTC6ArvtsbcTE",
        ),
        (
            48,
            "02e2aa01313d9e2503880ef3e8a44601a6c23859f2594992933ec5c187cdf1998e",
            "c9c0e8b4a238727b6ca74e55380eab1f26f84140ff748991823d365c0957e6af",
            0x5435_05bf,
            "tpubDAmAKKNbX96pa9P995dh8MGbZwJD2x1iHnuNS3q9EJsYg2m1e2FfuXk19qS8XQR5YhYJeU3fKb3tWBjPwmgnn5bSZ5xmyqjcLfNdTNuSxFV",
        ),
        (
            49,
            "021b25c6dd9c7f8fa94df76d80982bd6debdf7d54b39d00544a8e24478f17b4e24",
            "f7a78fc2e9d199c03a7c1517db0bc21381fa811e01444657880fb71c5039835b",
            0x5b2e_3338,
            "tpubDAp8jrkC2wWP17jXaeaMSaAZFSgFVCrivAkThY8YLU21ggrNecUvKDrMtQy1t3PhXkbR7U8eR1MwMavhe13H7X4oVgGnXJU8JyNJ4ENZXpQ",
        ),
        (
            84,
            "02a7d30ac6b0cd55b6868f5a65aff1dbdaa18f4315fe04de809fffb2899340ae0f",
            "7ff3ef3755cb2b57dfa7ad16c30495e05ee606c7febbc77596114c2bc594dfe6",
            0x46b0_f041,
            "tpubDAfQ7yTAsthfsx7AvnMtiDfGaYRx7z9zwcHew1P4CwmVBYq8YYHDVLU1sWuWvjF3v34iXkzvEsfoDdcuFkZhcxjTwDkcJ1yuUK4E3FAZRPq",
        ),
        (
            86,
            "0277bedbe3ec15f5a47023d8b0eb2246d9369a68dcfa25dca5b554320b30bd64a4",
            "57ff65dd86057350d40b72469af052c82cadb6c4e71a9f0de9b0c221ac1de2f3",
            0xd256_0d3d,
            "tpubDBgvz2FdpLmczSkPQPAYeKniHFRZtNoKCKvVyiBYLhZh3QDi1CCWg8qWf2Jftvbaw99Ur9N9PkkWVRvb7tYcpmEbKNNDYhDU949XsjPh7Gz",
        ),
    ];

    for &(purpose, pub_hex, cc_hex, pfp, expected_tpub) in two_step_testnet_vectors {
        let cbor = build_hdkey_cbor(
            pub_hex,
            cc_hex,
            None,
            &[(purpose, true), (1, true)],
            Some(BIP32_TV1_MASTER_FP),
            Some(2),
            Some(pfp),
        );
        let hd = HdKey::from_cbor(&cbor).expect("valid 2-step testnet hdkey");
        assert_eq!(hd.network, CoinNetwork::Testnet, "purpose {purpose}'/1'");
        assert_eq!(hd.to_xpub().as_deref(), Ok(expected_tpub));

        let ur_obj = Ur {
            ur_type: "hdkey".to_string(),
            cbor,
        };
        assert_eq!(decode_hdkey_ur(&ur_obj), Ok(hd));
        // Account enrollment (§4.1): BIP 48 is multisig-only (`UnsupportedDescriptor`), while
        // single-key BIPs 44/49/84/86 require 3-step `m/purpose'/coin'/account'` (`InvalidPath`).
        let expected_enroll_err = if purpose == 48 {
            AccountError::UnsupportedDescriptor
        } else {
            AccountError::InvalidPath
        };
        assert_eq!(decode_account_ur(&ur_obj), Err(expected_enroll_err));
    }

    // 2-step Mainnet `m/84'/0'` from BIP 32 Test Vector 1 seed:
    let m_84h_0h_pub = "024513e02517af5284a1705e06765a71786ecb6d8dd0f31e22b40365d29f992d80";
    let m_84h_0h_cc = "30493e4e7b143d9d9ae2c0a59bc374d040a14b0ee37ec70cba3a7b0ae8e4461b";
    let expected_m_84h_0h_xpub =
        "xpub6AHmbjdVAckDYp68ymb93PxoLnX6s7BKQUju4PQWTh6AVzUXoJoq1yXTqMgSdXfoMEbCZzvmLZeR5bMAExRaw9vxqzrvyFppkVhWXck85se";
    let cbor_2step_main = build_hdkey_cbor(
        m_84h_0h_pub,
        m_84h_0h_cc,
        None,
        &[(84, true), (0, true)],
        Some(BIP32_TV1_MASTER_FP),
        Some(2),
        Some(0x46b0_f041),
    );
    let hd_2step_main =
        decode_single_hdkey(&ur::encode_single("hdkey", &cbor_2step_main)).expect("m/84'/0'");
    assert_eq!(hd_2step_main.network, CoinNetwork::Mainnet);
    assert_eq!(
        hd_2step_main.to_xpub().as_deref(),
        Ok(expected_m_84h_0h_xpub)
    );

    // Refusals at exact depth 2: conflicting `use-info` and non-Bitcoin SLIP-44 coin types.
    let cbor_2step_main_with_testnet_ui = build_hdkey_cbor(
        m_84h_0h_pub,
        m_84h_0h_cc,
        Some(&encode_coininfo(305, Some(0), Some(1))),
        &[(84, true), (0, true)],
        Some(BIP32_TV1_MASTER_FP),
        Some(2),
        Some(0x46b0_f041),
    );
    assert_eq!(
        HdKey::from_cbor(&cbor_2step_main_with_testnet_ui),
        Err(AccountError::NetworkMismatch)
    );

    let cbor_2step_test_with_mainnet_ui = build_hdkey_cbor(
        "02a7d30ac6b0cd55b6868f5a65aff1dbdaa18f4315fe04de809fffb2899340ae0f",
        "7ff3ef3755cb2b57dfa7ad16c30495e05ee606c7febbc77596114c2bc594dfe6",
        Some(&encode_coininfo(40305, Some(0), Some(0))),
        &[(84, true), (1, true)],
        Some(BIP32_TV1_MASTER_FP),
        Some(2),
        Some(0x46b0_f041),
    );
    assert_eq!(
        HdKey::from_cbor(&cbor_2step_test_with_mainnet_ui),
        Err(AccountError::NetworkMismatch)
    );

    // Non-Bitcoin SLIP-44 coin types at depth 2 (`60'` Ethereum, `2'` Litecoin) must be refused.
    for (purpose, bad_coin) in [(84u32, 60u32), (44, 2)] {
        let bad_coin_2step = build_hdkey_cbor(
            m_84h_0h_pub,
            m_84h_0h_cc,
            None,
            &[(purpose, true), (bad_coin, true)],
            Some(BIP32_TV1_MASTER_FP),
            Some(2),
            Some(0x46b0_f041),
        );
        assert_eq!(
            decode_single_hdkey(&ur::encode_single("hdkey", &bad_coin_2step)),
            Err(AccountError::UnsupportedCoin)
        );
    }

    // Depth n + 1 = 3 (`m/84'/1'/0'` from BIP 32 Test Vector 1 seed):
    // Both `decode_single_hdkey` and `decode_single_account` infer Testnet and match the
    // independently derived BIP 32 `tpub`.
    let cbor_3step_test = build_hdkey_cbor(
        "037250fb8bc368072d81f1619d6e1d174c0b276f615ab7a8b00660168f38632688",
        "00b43c8f69fc37de32691dd408fec9e2df389a4a8ca97a6b9158d357af36cb6a",
        None,
        &[(84, true), (1, true), (0, true)],
        Some(BIP32_TV1_MASTER_FP),
        Some(3),
        Some(0xb706_ea64),
    );
    let expected_3step_tpub =
        "tpubDDNRbZGvdA33cgpY5uy2mmphT7sK4uciRjcQScSd64S5KRyZDxHcPuzs24or84Hywugb2JbEEt2jWH8fduiN9cmZzkSj8sSSx6txXkhXyZs";
    let ur_3step = ur::encode_single("crypto-hdkey", &cbor_3step_test);
    let hd_3step = decode_single_hdkey(&ur_3step).expect("valid 3-step m/84'/1'/0'");
    assert_eq!(hd_3step.network, CoinNetwork::Testnet);
    assert_eq!(hd_3step.to_xpub().as_deref(), Ok(expected_3step_tpub));

    let enrolled = decode_single_account(&ur_3step).expect("valid 3-step testnet account");
    assert_eq!(enrolled.master_fingerprint, [0x34, 0x42, 0x19, 0x3e]);
    assert_eq!(enrolled.descriptors.len(), 1);
    assert_eq!(
        enrolled.descriptors[0].to_descriptor_string(),
        format!("wpkh([3442193e/84'/1'/0']{expected_3step_tpub})")
    );
}

#[test]
fn consume_v1_key_exp_validates_nested_address_tags_and_map_boundaries() {
    // Published 20-byte HASH160 of BIP 32 Test Vector 1's master public key.
    let hash160 = hex_decode(BIP32_TV1_MASTER_HASH160_HEX).expect("20-byte HASH160");
    assert_eq!(hash160.len(), 20);

    // First entry in every bundle: the published BCR-2020-015 BIP 84 `wpkh` HD descriptor
    // (`#6.308(#6.404(#6.303({...})))`).
    let valid_v1_wpkh = {
        let mut e = Vec::new();
        write_tag(&mut e, 308);
        write_tag(&mut e, 404);
        write_tag(&mut e, 303);
        e.extend_from_slice(&bcr_official_bip84_hdkey_cbor(true));
        e
    };

    // Wrap a second `#6.308(<second_script_exp>)` entry inside a BCR-2020-015 `#6.311`
    // `ur:crypto-account` bundle so `read_v1_output_expr` dispatches to `consume_v1_key_exp`.
    let wrap_v1_account = |second_script_exp: &[u8]| -> String {
        let mut cbor = Vec::new();
        write_tag(&mut cbor, 311);
        write_map_head(&mut cbor, 2);
        write_uint(&mut cbor, 1);
        write_uint(&mut cbor, u64::from(BCR_OFFICIAL_MASTER_FP));
        write_uint(&mut cbor, 2);
        write_array_head(&mut cbor, 2);
        cbor.extend_from_slice(&valid_v1_wpkh);
        write_tag(&mut cbor, 308);
        cbor.extend_from_slice(second_script_exp);
        ur::encode_single("crypto-account", &cbor)
    };

    // Wrap an address CBOR item `#6.307(...)` or `#6.40307(...)` inside `#6.410` (`cosigner`),
    // which calls `consume_v1_key_exp` directly (unlike a top-level `#6.308(#6.307(...))`).
    let wrap_cosigner = |addr_cbor: &[u8]| -> Vec<u8> {
        let mut e = Vec::new();
        write_tag(&mut e, 410);
        e.extend_from_slice(addr_cbor);
        e
    };

    let build_address_cbor = |addr_tag: u64,
                              coininfo: Option<&[u8]>,
                              addr_type: Option<u64>,
                              payload: Option<&[u8]>|
     -> Vec<u8> {
        let mut out = Vec::new();
        write_tag(&mut out, addr_tag);
        let count = u64::from(coininfo.is_some())
            + u64::from(addr_type.is_some())
            + u64::from(payload.is_some());
        write_map_head(&mut out, count);
        if let Some(ci) = coininfo {
            write_uint(&mut out, 1);
            out.extend_from_slice(ci);
        }
        if let Some(t) = addr_type {
            write_uint(&mut out, 2);
            write_uint(&mut out, t);
        }
        if let Some(b) = payload {
            write_uint(&mut out, 3);
            write_bytes(&mut out, b);
        }
        out
    };

    let ci_btc_v1 = encode_coininfo(305, Some(0), Some(0));
    let ci_btc_v2 = encode_coininfo(40305, Some(0), Some(1));

    // Accept cases across map sizes 1, 2, and 3 for both `#6.307` (v1) and `#6.40307` (v2).
    // Note on spec vs decoder: BCR-2020-009 CDDL requires key 3 (`bytes`) and BCR-2020-010
    // places `address` at `output-exp` rather than `key-exp`; `consume_v1_key_exp` permits
    // skipping `#6.307` / `#6.40307` inside a skipped key expression with 1..=3 of keys
    // `{1, 2, 3}` while still validating canonical dCBOR framing and Bitcoin-only `coininfo`.
    let accepted_addresses = [
        // count = 1 (each valid key 1, 2, 3 individually)
        build_address_cbor(307, None, None, Some(&hash160)),
        build_address_cbor(40307, None, None, Some(&hash160)),
        build_address_cbor(307, Some(&ci_btc_v1), None, None),
        build_address_cbor(307, None, Some(0), None),
        // count = 2
        build_address_cbor(307, Some(&ci_btc_v1), None, Some(&hash160)),
        build_address_cbor(40307, None, Some(2), Some(&hash160)),
        // count = 3 (full BCR-2020-009 address map)
        build_address_cbor(307, Some(&ci_btc_v1), Some(0), Some(&hash160)),
        build_address_cbor(40307, Some(&ci_btc_v2), Some(2), Some(&hash160)),
    ];

    for (idx, addr) in accepted_addresses.iter().enumerate() {
        let acc = decode_single_account(&wrap_v1_account(&wrap_cosigner(addr)))
            .unwrap_or_else(|e| panic!("accepted address case {idx} failed: {e:?}"));
        assert_eq!(acc.master_fingerprint, [0x37, 0xb5, 0xee, 0xd4]);
        assert_eq!(acc.descriptors.len(), 1);
        assert_eq!(
            acc.descriptors[0].to_descriptor_string(),
            BCR_BIP84_EXPECTED_DESCRIPTOR
        );
    }

    // Exercise `consume_v1_key_exp` with `#6.307` / `#6.40307` through every other caller:
    // `pk`, `combo`, `pkh`, `wpkh`, `tr`, `sh(wpkh)`, `sh(cosigner)`, `wsh(cosigner)`,
    // `sh(wsh(cosigner))`, `wsh(multi)`, and v2 `account-descriptor` (`read_v2_output_descriptor`).
    let full_addr_v1 = build_address_cbor(307, Some(&ci_btc_v1), Some(0), Some(&hash160));
    let full_addr_v2 = build_address_cbor(40307, Some(&ci_btc_v1), Some(2), Some(&hash160));

    for tag_chain in [
        &[402u64][..],
        &[405][..],
        &[403][..],
        &[404][..],
        &[409][..],
        &[400, 404][..],
        &[400, 410][..],
        &[401, 410][..],
        &[400, 401, 410][..],
    ] {
        let mut expr = Vec::new();
        for &t in tag_chain {
            write_tag(&mut expr, t);
        }
        expr.extend_from_slice(&full_addr_v1);
        let acc = decode_single_account(&wrap_v1_account(&expr)).expect("skipped address key-exp");
        assert_eq!(acc.descriptors.len(), 1);
        assert_eq!(
            acc.descriptors[0].to_descriptor_string(),
            BCR_BIP84_EXPECTED_DESCRIPTOR
        );
    }

    // Inside `wsh(multi(1, [#6.307({...})]))` in v1 `crypto-account`:
    let mut multi_with_addr = Vec::new();
    write_tag(&mut multi_with_addr, 401);
    write_tag(&mut multi_with_addr, 406);
    write_map_head(&mut multi_with_addr, 2);
    write_uint(&mut multi_with_addr, 1);
    write_uint(&mut multi_with_addr, 1);
    write_uint(&mut multi_with_addr, 2);
    write_array_head(&mut multi_with_addr, 1);
    multi_with_addr.extend_from_slice(&full_addr_v1);
    let acc_multi = decode_single_account(&wrap_v1_account(&multi_with_addr))
        .expect("wsh(multi) with address key-exp skipped");
    assert_eq!(acc_multi.descriptors.len(), 1);

    // Inside v2 `account-descriptor` (`BCR-2023-019`) skipped `pk(@0)#nn3klcel` entry:
    let mut v2_bundle = Vec::new();
    write_tag(&mut v2_bundle, 40311);
    write_map_head(&mut v2_bundle, 2);
    write_uint(&mut v2_bundle, 1);
    write_uint(&mut v2_bundle, u64::from(BCR_OFFICIAL_MASTER_FP));
    write_uint(&mut v2_bundle, 2);
    write_array_head(&mut v2_bundle, 2);
    // Entry 1: valid BIP 84 `wpkh(@0)#zwxyzmuc`.
    write_tag(&mut v2_bundle, 40308);
    write_map_head(&mut v2_bundle, 2);
    write_uint(&mut v2_bundle, 1);
    write_text(&mut v2_bundle, "wpkh(@0)#zwxyzmuc");
    write_uint(&mut v2_bundle, 2);
    write_array_head(&mut v2_bundle, 1);
    write_tag(&mut v2_bundle, 40303);
    v2_bundle.extend_from_slice(&bcr_official_bip84_hdkey_cbor(true));
    // Entry 2: skipped `pk(@0)#nn3klcel` with `#6.40307` in `keys`.
    write_tag(&mut v2_bundle, 40308);
    write_map_head(&mut v2_bundle, 2);
    write_uint(&mut v2_bundle, 1);
    write_text(&mut v2_bundle, "pk(@0)#nn3klcel");
    write_uint(&mut v2_bundle, 2);
    write_array_head(&mut v2_bundle, 1);
    v2_bundle.extend_from_slice(&full_addr_v2);

    let acc_v2 = decode_single_account(&ur::encode_single("account-descriptor", &v2_bundle))
        .expect("v2 bundle with skipped address key-exp");
    assert_eq!(acc_v2.descriptors.len(), 1);
    assert_eq!(
        acc_v2.descriptors[0].to_descriptor_string(),
        BCR_BIP84_EXPECTED_DESCRIPTOR
    );

    // Standalone `ur:crypto-output` and `ur:output-descriptor` wrapping an address must NOT
    // enroll an account (`consume_v1_key_exp` returns `Ok(None)` -> `UnsupportedDescriptor`).
    let mut standalone_co = Vec::new();
    write_tag(&mut standalone_co, 404);
    standalone_co.extend_from_slice(&full_addr_v1);
    assert_eq!(
        decode_single_account(&ur::encode_single("crypto-output", &standalone_co)),
        Err(AccountError::UnsupportedDescriptor)
    );

    let mut standalone_od = Vec::new();
    write_tag(&mut standalone_od, 40308);
    write_map_head(&mut standalone_od, 2);
    write_uint(&mut standalone_od, 1);
    write_text(&mut standalone_od, "wpkh(@0)#zwxyzmuc");
    write_uint(&mut standalone_od, 2);
    write_array_head(&mut standalone_od, 1);
    standalone_od.extend_from_slice(&full_addr_v2);
    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &standalone_od)),
        Err(AccountError::UnsupportedDescriptor)
    );

    // Refusals on malformed `#6.307` / `#6.40307` maps inside `consume_v1_key_exp`:

    // 1. `count = 0` (`n - 1` below lower limit 1) for both 307 and 40307 -> `InvalidMapKey`.
    for addr_tag in [307u64, 40307] {
        let empty_addr = build_address_cbor(addr_tag, None, None, None);
        assert_eq!(
            decode_single_account(&wrap_v1_account(&wrap_cosigner(&empty_addr))),
            Err(AccountError::InvalidMapKey)
        );
    }

    // 2. `count = 4` (`n + 1` above upper limit 3) -> rejected at the map-head bound with
    //    `InvalidMapKey` BEFORE inspecting entry 1 (verified by putting coin_type 60 in key 1).
    for addr_tag in [307u64, 40307] {
        let mut four_entry_addr = Vec::new();
        write_tag(&mut four_entry_addr, addr_tag);
        write_map_head(&mut four_entry_addr, 4);
        write_uint(&mut four_entry_addr, 1);
        four_entry_addr.extend_from_slice(&encode_coininfo(305, Some(60), None));
        write_uint(&mut four_entry_addr, 2);
        write_uint(&mut four_entry_addr, 0);
        write_uint(&mut four_entry_addr, 3);
        write_bytes(&mut four_entry_addr, &hash160);
        write_uint(&mut four_entry_addr, 4);
        write_uint(&mut four_entry_addr, 0);
        assert_eq!(
            decode_single_account(&wrap_v1_account(&wrap_cosigner(&four_entry_addr))),
            Err(AccountError::InvalidMapKey)
        );
    }

    // 3. Unknown map key (`0` or `4`) with valid count 1 -> `InvalidMapKey`.
    for bad_key in [0u64, 4] {
        let mut unknown_k = Vec::new();
        write_tag(&mut unknown_k, 307);
        write_map_head(&mut unknown_k, 1);
        write_uint(&mut unknown_k, bad_key);
        write_uint(&mut unknown_k, 0);
        assert_eq!(
            decode_single_account(&wrap_v1_account(&wrap_cosigner(&unknown_k))),
            Err(AccountError::InvalidMapKey)
        );
    }

    // 4. Duplicate (`2, 2`) and descending (`3, 2`) dCBOR map keys -> `InvalidMapKey`.
    let mut dup_k = Vec::new();
    write_tag(&mut dup_k, 307);
    write_map_head(&mut dup_k, 2);
    write_uint(&mut dup_k, 2);
    write_uint(&mut dup_k, 0);
    write_uint(&mut dup_k, 2);
    write_uint(&mut dup_k, 1);
    assert_eq!(
        decode_single_account(&wrap_v1_account(&wrap_cosigner(&dup_k))),
        Err(AccountError::InvalidMapKey)
    );

    let mut desc_k = Vec::new();
    write_tag(&mut desc_k, 40307);
    write_map_head(&mut desc_k, 2);
    write_uint(&mut desc_k, 3);
    write_bytes(&mut desc_k, &hash160);
    write_uint(&mut desc_k, 2);
    write_uint(&mut desc_k, 0);
    assert_eq!(
        decode_single_account(&wrap_v1_account(&wrap_cosigner(&desc_k))),
        Err(AccountError::InvalidMapKey)
    );

    // 5. Key 1 (`coininfo`) semantic and tag rejections: non-Bitcoin coin 60 (`UnsupportedCoin`),
    //    conflicting type=1 / network=0 (`NetworkMismatch`), wrong tag 304 (`UnexpectedTag`).
    let addr_eth = build_address_cbor(
        307,
        Some(&encode_coininfo(305, Some(60), None)),
        None,
        Some(&hash160),
    );
    assert_eq!(
        decode_single_account(&wrap_v1_account(&wrap_cosigner(&addr_eth))),
        Err(AccountError::UnsupportedCoin)
    );

    let addr_net_conflict = build_address_cbor(
        40307,
        Some(&encode_coininfo(40305, Some(1), Some(0))),
        None,
        Some(&hash160),
    );
    assert_eq!(
        decode_single_account(&wrap_v1_account(&wrap_cosigner(&addr_net_conflict))),
        Err(AccountError::NetworkMismatch)
    );

    let mut wrong_ci_tag = Vec::new();
    write_tag(&mut wrong_ci_tag, 304);
    write_map_head(&mut wrong_ci_tag, 0);
    let addr_bad_ci_tag = build_address_cbor(307, Some(&wrong_ci_tag), None, Some(&hash160));
    assert_eq!(
        decode_single_account(&wrap_v1_account(&wrap_cosigner(&addr_bad_ci_tag))),
        Err(AccountError::UnexpectedTag)
    );

    // 6. Wrong CBOR major types for keys 1, 2, and 3, plus truncated map body.
    let mut bad_k1_type = Vec::new();
    write_tag(&mut bad_k1_type, 307);
    write_map_head(&mut bad_k1_type, 1);
    write_uint(&mut bad_k1_type, 1);
    write_map_head(&mut bad_k1_type, 0); // untagged map instead of #6.305
    assert_eq!(
        decode_single_account(&wrap_v1_account(&wrap_cosigner(&bad_k1_type))),
        Err(AccountError::Cbor(CborError::UnexpectedType))
    );

    let mut bad_k2_type = Vec::new();
    write_tag(&mut bad_k2_type, 307);
    write_map_head(&mut bad_k2_type, 1);
    write_uint(&mut bad_k2_type, 2);
    write_text(&mut bad_k2_type, "p2pkh"); // text instead of uint
    assert_eq!(
        decode_single_account(&wrap_v1_account(&wrap_cosigner(&bad_k2_type))),
        Err(AccountError::Cbor(CborError::UnexpectedType))
    );

    let mut bad_k3_type = Vec::new();
    write_tag(&mut bad_k3_type, 40307);
    write_map_head(&mut bad_k3_type, 1);
    write_uint(&mut bad_k3_type, 3);
    write_uint(&mut bad_k3_type, 0); // uint instead of bytes
    assert_eq!(
        decode_single_account(&wrap_v1_account(&wrap_cosigner(&bad_k3_type))),
        Err(AccountError::Cbor(CborError::UnexpectedType))
    );

    // Raw hand-encoded truncated `#6.307` (`d9 0133 a2 02 00` — map(2) with only 1 pair).
    let truncated_addr = [0xd9, 0x01, 0x33, 0xa2, 0x02, 0x00];
    assert_eq!(
        decode_single_account(&wrap_v1_account(&wrap_cosigner(&truncated_addr))),
        Err(AccountError::Cbor(CborError::Truncated))
    );
}

#[test]
fn v2_output_descriptor_and_enrollment_boundaries_cover_limits_and_refusals() {
    let hd_84 = bcr_official_bip84_hdkey_cbor(true);

    let valid_v2_wpkh = {
        let mut out = Vec::new();
        write_tag(&mut out, 40308);
        write_map_head(&mut out, 2);
        write_uint(&mut out, 1);
        write_text(&mut out, "wpkh(@0)#zwxyzmuc");
        write_uint(&mut out, 2);
        write_array_head(&mut out, 1);
        write_tag(&mut out, 40303);
        out.extend_from_slice(&hd_84);
        out
    };

    let wrap_v2_bundle = |entries: &[Vec<u8>]| -> String {
        let mut cbor = Vec::new();
        write_tag(&mut cbor, 40311);
        write_map_head(&mut cbor, 2);
        write_uint(&mut cbor, 1);
        write_uint(&mut cbor, u64::from(BCR_OFFICIAL_MASTER_FP));
        write_uint(&mut cbor, 2);
        write_array_head(&mut cbor, entries.len() as u64);
        for e in entries {
            cbor.extend_from_slice(e);
        }
        ur::encode_single("account-descriptor", &cbor)
    };

    // 1. `source` text length boundary in `read_v2_output_descriptor`: 511, 512 (accepted), 513 (Size).
    // Build a balanced skipped expression `pk(@0/00.../0)` of exact byte length `target_len`.
    for (target_len, should_pass) in [(511usize, true), (512, true), (513, false)] {
        // Prefix `pk(@0/` is 6 bytes, suffix `)` is 1 byte -> filler is `target_len - 7` zeros.
        let filler = "0".repeat(target_len - 7);
        let src = format!("pk(@0/{filler})");
        assert_eq!(src.len(), target_len);

        let mut entry = Vec::new();
        write_tag(&mut entry, 40308);
        write_map_head(&mut entry, 2);
        write_uint(&mut entry, 1);
        write_text(&mut entry, &src);
        write_uint(&mut entry, 2);
        write_array_head(&mut entry, 1);
        write_tag(&mut entry, 40303);
        entry.extend_from_slice(&hd_84);

        let res = decode_single_account(&wrap_v2_bundle(&[valid_v2_wpkh.clone(), entry]));
        if should_pass {
            let acc = res.expect("source length <= 512 must pass");
            assert_eq!(acc.descriptors.len(), 1);
        } else {
            assert_eq!(res, Err(AccountError::Size));
        }
    }

    // 2. `name` (key 3) and `note` (key 4) individual 256-byte limits at 255, 256, 257.
    for field_key in [3u64, 4] {
        for (len, should_pass) in [(255usize, true), (256, true), (257, false)] {
            let mut od = Vec::new();
            write_tag(&mut od, 40308);
            write_map_head(&mut od, 3);
            write_uint(&mut od, 1);
            write_text(&mut od, "wpkh(@0)#zwxyzmuc");
            write_uint(&mut od, 2);
            write_array_head(&mut od, 1);
            write_tag(&mut od, 40303);
            od.extend_from_slice(&hd_84);
            write_uint(&mut od, field_key);
            write_text(&mut od, &"x".repeat(len));

            let res = decode_single_account(&ur::encode_single("output-descriptor", &od));
            if should_pass {
                assert!(res.is_ok(), "key {field_key} len {len}");
            } else {
                assert_eq!(res, Err(AccountError::Size), "key {field_key} len {len}");
            }
        }
    }

    // 3. Skipped v2 expression missing `keys` (`has_keys == false`) and `MAX_MULTI_KEYS = 20`
    //    at `klen` = 19, 20 (accepted), and 21 (refused), plus missing `@0` placeholder.
    let mut skipped_no_keys = Vec::new();
    write_tag(&mut skipped_no_keys, 40308);
    write_map_head(&mut skipped_no_keys, 1);
    write_uint(&mut skipped_no_keys, 1);
    write_text(&mut skipped_no_keys, "pk(@0)#nn3klcel");
    assert_eq!(
        decode_single_account(&wrap_v2_bundle(&[valid_v2_wpkh.clone(), skipped_no_keys])),
        Err(AccountError::UnsupportedDescriptor)
    );

    let mut skipped_no_placeholder = Vec::new();
    write_tag(&mut skipped_no_placeholder, 40308);
    write_map_head(&mut skipped_no_placeholder, 2);
    write_uint(&mut skipped_no_placeholder, 1);
    write_text(&mut skipped_no_placeholder, "pk(02)");
    write_uint(&mut skipped_no_placeholder, 2);
    write_array_head(&mut skipped_no_placeholder, 1);
    write_tag(&mut skipped_no_placeholder, 40303);
    skipped_no_placeholder.extend_from_slice(&hd_84);
    assert_eq!(
        decode_single_account(&wrap_v2_bundle(&[
            valid_v2_wpkh.clone(),
            skipped_no_placeholder
        ])),
        Err(AccountError::UnsupportedDescriptor)
    );

    for (klen, should_pass) in [(19usize, true), (20, true), (21, false)] {
        let mut multi_v2 = Vec::new();
        write_tag(&mut multi_v2, 40308);
        write_map_head(&mut multi_v2, 2);
        write_uint(&mut multi_v2, 1);
        write_text(&mut multi_v2, "wsh(multi(1,@0))#ndnuh6q7");
        write_uint(&mut multi_v2, 2);
        write_array_head(&mut multi_v2, klen as u64);
        for _ in 0..klen {
            write_tag(&mut multi_v2, 40303);
            multi_v2.extend_from_slice(&hd_84);
        }
        let res = decode_single_account(&wrap_v2_bundle(&[valid_v2_wpkh.clone(), multi_v2]));
        if should_pass {
            assert!(res.is_ok(), "klen = {klen}");
        } else {
            assert_eq!(res, Err(AccountError::UnsupportedDescriptor));
        }
    }

    // 4. BIP 380 checksum suffix edge cases: 8-char suffix containing `#`, 1-char flip, 7/9 chars.
    for bad_src in [
        "wpkh(@0)#zwxy#muc",
        "wpkh(@0)#zwxyzmu#",
        "wpkh(@0)#zwxyzmua",
        "wpkh(@0)#zwxyzmu",
        "wpkh(@0)#zwxyzmuc0",
    ] {
        let mut bad_csum_od = Vec::new();
        write_tag(&mut bad_csum_od, 40308);
        write_map_head(&mut bad_csum_od, 2);
        write_uint(&mut bad_csum_od, 1);
        write_text(&mut bad_csum_od, bad_src);
        write_uint(&mut bad_csum_od, 2);
        write_array_head(&mut bad_csum_od, 1);
        write_tag(&mut bad_csum_od, 40303);
        bad_csum_od.extend_from_slice(&hd_84);
        assert_eq!(
            decode_single_account(&ur::encode_single("output-descriptor", &bad_csum_od)),
            Err(AccountError::UnsupportedDescriptor),
            "{bad_src}"
        );
    }

    // 5. `template_has_children` vs `hdkey.children`: `wpkh(@0)` accepts `hdkey.children = <0;1>/*`,
    //    whereas `wpkh(@0/<0;1>/*)` refuses duplicate `hdkey.children` with `InvalidPath`.
    let hd_84_with_children = {
        let pubkey = hex_decode(BCR_BIP84_PUBKEY_HEX).expect("pubkey");
        let cc = hex_decode(BCR_BIP84_CHAIN_CODE_HEX).expect("cc");
        let mut out = Vec::new();
        write_map_head(&mut out, 5);
        write_uint(&mut out, 3);
        write_bytes(&mut out, &pubkey);
        write_uint(&mut out, 4);
        write_bytes(&mut out, &cc);
        write_uint(&mut out, 6);
        write_tag(&mut out, 304);
        write_map_head(&mut out, 3);
        write_uint(&mut out, 1);
        write_array_head(&mut out, 6);
        write_uint(&mut out, 84);
        write_bool(&mut out, true);
        write_uint(&mut out, 0);
        write_bool(&mut out, true);
        write_uint(&mut out, 0);
        write_bool(&mut out, true);
        write_uint(&mut out, 2);
        write_uint(&mut out, u64::from(BCR_OFFICIAL_MASTER_FP));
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
        write_uint(&mut out, u64::from(BCR_BIP84_PARENT_FP));
        out
    };

    for (tmpl, want_ok) in [("wpkh(@0)", true), ("wpkh(@0/<0;1>/*)", false)] {
        let mut od = Vec::new();
        write_tag(&mut od, 40308);
        write_map_head(&mut od, 2);
        write_uint(&mut od, 1);
        write_text(&mut od, tmpl);
        write_uint(&mut od, 2);
        write_array_head(&mut od, 1);
        write_tag(&mut od, 40303);
        od.extend_from_slice(&hd_84_with_children);
        let res = decode_single_account(&ur::encode_single("output-descriptor", &od));
        if want_ok {
            let acc = res.expect("wpkh(@0) with hdkey.children must succeed");
            assert_eq!(
                acc.descriptors[0].to_descriptor_string(),
                BCR_BIP84_EXPECTED_DESCRIPTOR
            );
        } else {
            assert_eq!(res, Err(AccountError::InvalidPath));
        }
    }

    // 6. `build_enrolled_descriptor` & `MAX_DESCRIPTORS = 32` boundaries:
    //    - Inner `hdkey` without `origin.source_fingerprint` inherits `top_master_fp` in
    //      `account-descriptor`, but fails standalone `output-descriptor` with
    //      `MissingMasterFingerprint`.
    let hd_84_no_sfp = bcr_official_bip84_hdkey_cbor(false);
    let mut od_no_sfp = Vec::new();
    write_tag(&mut od_no_sfp, 40308);
    write_map_head(&mut od_no_sfp, 2);
    write_uint(&mut od_no_sfp, 1);
    write_text(&mut od_no_sfp, "wpkh(@0)#zwxyzmuc");
    write_uint(&mut od_no_sfp, 2);
    write_array_head(&mut od_no_sfp, 1);
    write_tag(&mut od_no_sfp, 40303);
    od_no_sfp.extend_from_slice(&hd_84_no_sfp);

    assert_eq!(
        decode_single_account(&ur::encode_single("output-descriptor", &od_no_sfp)),
        Err(AccountError::MissingMasterFingerprint)
    );
    let inherited =
        decode_single_account(&wrap_v2_bundle(core::slice::from_ref(&od_no_sfp))).expect("inherit");
    assert_eq!(
        inherited.descriptors[0].to_descriptor_string(),
        BCR_BIP84_EXPECTED_DESCRIPTOR
    );

    //    - Conflicting `top_master_fp` vs `origin.source_fingerprint` -> `FingerprintMismatch`.
    let mut conflict_bundle = Vec::new();
    write_tag(&mut conflict_bundle, 40311);
    write_map_head(&mut conflict_bundle, 2);
    write_uint(&mut conflict_bundle, 1);
    write_uint(&mut conflict_bundle, u64::from(BIP32_TV1_MASTER_FP));
    write_uint(&mut conflict_bundle, 2);
    write_array_head(&mut conflict_bundle, 1);
    conflict_bundle.extend_from_slice(&valid_v2_wpkh);
    assert_eq!(
        decode_single_account(&ur::encode_single("account-descriptor", &conflict_bundle)),
        Err(AccountError::FingerprintMismatch)
    );

    //    - Script purpose mismatch (`tr(@0)` wrapping `84'` key) -> `UnsupportedDescriptor`.
    let mut purpose_mismatch_od = Vec::new();
    write_tag(&mut purpose_mismatch_od, 40308);
    write_map_head(&mut purpose_mismatch_od, 2);
    write_uint(&mut purpose_mismatch_od, 1);
    write_text(&mut purpose_mismatch_od, "tr(@0)");
    write_uint(&mut purpose_mismatch_od, 2);
    write_array_head(&mut purpose_mismatch_od, 1);
    write_tag(&mut purpose_mismatch_od, 40303);
    purpose_mismatch_od.extend_from_slice(&hd_84);
    assert_eq!(
        decode_single_account(&ur::encode_single(
            "output-descriptor",
            &purpose_mismatch_od
        )),
        Err(AccountError::UnsupportedDescriptor)
    );

    //    - Partial origin (`depth: Some(4)` on 3-step `84'/0'/0'`): `HdKey::from_cbor` accepts per
    //      BCR-2020-007, whereas `decode_single_account` refuses with `IncompleteOrigin`.
    let hd_partial_3step = build_hdkey_cbor(
        BCR_BIP84_PUBKEY_HEX,
        BCR_BIP84_CHAIN_CODE_HEX,
        None,
        &[(84, true), (0, true), (0, true)],
        Some(BCR_OFFICIAL_MASTER_FP),
        Some(4),
        Some(BCR_BIP84_PARENT_FP),
    );
    assert!(HdKey::from_cbor(&hd_partial_3step).is_ok());
    assert_eq!(
        decode_single_account(&ur::encode_single("hdkey", &hd_partial_3step)),
        Err(AccountError::IncompleteOrigin)
    );

    //    - Unhardened account step (`m/84'/0'/0`) -> `InvalidPath`.
    let hd_unhardened_acct = build_hdkey_cbor(
        BCR_BIP84_PUBKEY_HEX,
        BCR_BIP84_CHAIN_CODE_HEX,
        None,
        &[(84, true), (0, true), (0, false)],
        Some(BCR_OFFICIAL_MASTER_FP),
        Some(3),
        Some(BCR_BIP84_PARENT_FP),
    );
    assert_eq!(
        decode_single_account(&ur::encode_single("hdkey", &hd_unhardened_acct)),
        Err(AccountError::InvalidPath)
    );

    //    - Fully hardened path one step too long (`m/84'/0'/0'/0'`) -> `InvalidPath`.
    let hd_four_hardened = build_hdkey_cbor(
        BCR_BIP84_PUBKEY_HEX,
        BCR_BIP84_CHAIN_CODE_HEX,
        None,
        &[(84, true), (0, true), (0, true), (0, true)],
        Some(BCR_OFFICIAL_MASTER_FP),
        Some(4),
        Some(BCR_BIP84_PARENT_FP),
    );
    assert_eq!(
        decode_single_account(&ur::encode_single("hdkey", &hd_four_hardened)),
        Err(AccountError::InvalidPath)
    );

    //    - `MAX_DESCRIPTORS = 32` at 31, 32 (accepted: 1 wpkh + N-1 skipped), and 33 (refused).
    let skipped_pk = {
        let mut out = Vec::new();
        write_tag(&mut out, 40308);
        write_map_head(&mut out, 2);
        write_uint(&mut out, 1);
        write_text(&mut out, "pk(@0)#nn3klcel");
        write_uint(&mut out, 2);
        write_array_head(&mut out, 1);
        write_tag(&mut out, 40303);
        out.extend_from_slice(&hd_84);
        out
    };
    for (total_descs, should_pass) in [(31usize, true), (32, true), (33, false)] {
        let mut entries = Vec::with_capacity(total_descs);
        entries.push(valid_v2_wpkh.clone());
        for _ in 1..total_descs {
            entries.push(skipped_pk.clone());
        }
        let res = decode_single_account(&wrap_v2_bundle(&entries));
        if should_pass {
            let acc = res.expect("descriptor count <= 32");
            assert_eq!(acc.descriptors.len(), 1);
        } else {
            assert_eq!(res, Err(AccountError::UnsupportedDescriptor));
        }
    }

    // 7. Multipart `AccountScanner` end-to-end scan of an `account-descriptor` bundle carrying
    //    both `wpkh(@0)` and a skipped `pk(@0)` entry.
    let mut raw_bundle = Vec::new();
    write_tag(&mut raw_bundle, 40311);
    write_map_head(&mut raw_bundle, 2);
    write_uint(&mut raw_bundle, 1);
    write_uint(&mut raw_bundle, u64::from(BCR_OFFICIAL_MASTER_FP));
    write_uint(&mut raw_bundle, 2);
    write_array_head(&mut raw_bundle, 2);
    raw_bundle.extend_from_slice(&valid_v2_wpkh);
    raw_bundle.extend_from_slice(&skipped_pk);

    let mut enc = UrEncoder::new("account-descriptor", &raw_bundle, 30).expect("multipart encoder");
    assert!(!enc.is_single_part());
    let mut scanner = AccountScanner::new();
    let mut completed = None;
    for _ in 0..(enc.seq_len() + 4) {
        let frame = enc.next_part_qr();
        if let AccountProgress::Complete(acc) = scanner.receive(&frame).expect("valid frame") {
            completed = Some(acc);
            break;
        }
    }
    let scanned = completed.expect("multipart scan completed");
    assert_eq!(scanned.descriptors[0].script, AccountScript::P2wpkh);
    assert_eq!(
        scanned.descriptors[0].to_descriptor_string(),
        BCR_BIP84_EXPECTED_DESCRIPTOR
    );
}

#[test]
fn children_that_describe_another_key_are_refused() {
    // #686, F-13: the fingerprint and depth in `children` were read and
    // ignored. BCR-2020-007: a template starts at the key itself, whose
    // HASH160 begins with 414cdece (hashlib in Python), and `<0;1>/*` is two
    // steps deep.
    let with_children = |fp: Option<u32>, depth: Option<u8>| {
        let mut children = Vec::new();
        write_tag(&mut children, 304);
        let fields = 1 + u64::from(fp.is_some()) + u64::from(depth.is_some());
        write_map_head(&mut children, fields);
        write_uint(&mut children, 1);
        write_array_head(&mut children, 3);
        write_array_head(&mut children, 4);
        for (step, hardened) in [(0, false), (1, false)] {
            write_uint(&mut children, step);
            write_bool(&mut children, hardened);
        }
        write_array_head(&mut children, 0);
        write_bool(&mut children, false);
        if let Some(fp) = fp {
            write_uint(&mut children, 2);
            write_uint(&mut children, u64::from(fp));
        }
        if let Some(d) = depth {
            write_uint(&mut children, 3);
            write_uint(&mut children, u64::from(d));
        }
        // Key 7 goes before key 8, the parent fingerprint, which ends the map.
        let mut key = bcr_official_bip84_hdkey_cbor(true);
        let at = key.len() - 6;
        assert_eq!(key[at], 8);
        key[0] += 1;
        key.splice(at..at, [&[7u8][..], &children].concat());
        decode_account_ur(&Ur {
            ur_type: "crypto-hdkey".into(),
            cbor: key,
        })
        .map(|a| a.descriptors[0].to_descriptor_string())
    };
    for (fp, depth) in [
        (None, None),
        (Some(0x414c_dece), None),
        (Some(0x414c_dece), Some(2)),
    ] {
        assert_eq!(
            with_children(fp, depth).as_deref(),
            Ok(BCR_BIP84_EXPECTED_DESCRIPTOR),
            "{fp:?} {depth:?}"
        );
    }
    assert_eq!(
        with_children(Some(0xdead_beef), None),
        Err(AccountError::FingerprintMismatch)
    );
    assert_eq!(
        with_children(Some(BCR_OFFICIAL_MASTER_FP), None),
        Err(AccountError::FingerprintMismatch)
    );
    for depth in [0, 1, 3, 250] {
        assert_eq!(
            with_children(None, Some(depth)),
            Err(AccountError::InvalidPath),
            "{depth}"
        );
    }
}
