//! Property and exhaustive mutation tests checking that damaged or spliced
//! account-export QRs never silently enroll a different account (#482 / #217).
//!
//! ## Readers and account forms covered
//!
//! 1. [`decode_single_account`] and [`AccountScanner`] (BC-UR, single-frame and
//!    multipart fountain):
//!    - `ur:crypto-account` (BCR-2020-015 v1 bundle)
//!    - `ur:account-descriptor` (BCR-2023-019 v2 bundle)
//!    - `ur:crypto-output` (BCR-2020-010 v1 single descriptor)
//!    - `ur:output-descriptor` (BCR-2023-010 v2 single descriptor, with and
//!      without an inner BIP 380 `#checksum`)
//!    - `ur:crypto-hdkey` (BCR-2020-007 v1 HD key)
//!    - `ur:hdkey` (BCR-2020-007 v2/short alias, both single-part and
//!      `seq_len = 1` multipart `ur:hdkey/1-1/...`)
//! 2. [`BbqrDecoder::for_text`] (Coinkite BBQr `U` UTF-8 text, single-frame and
//!    multi-frame):
//!    - `B$HU` (upper-case hex)
//!    - `B$2U` (unpadded RFC 4648 Base32)
//!    - `B$ZU` (raw RFC 1951 DEFLATE `wbits = -10` + Base32)
//!    - Unchecksummed BIP 380 descriptor text (`wpkh([fp/84'/0'/0']xpub...)`)
//!      and SeedSigner/Krux bare key expressions (`[fp/84'/0'/0']xpub...` and
//!      `[fp/84'/0'/0']zpub...`, classified by [`bare_key_script`]) inside BBQr `U`.
//!
//! ## Sources of starting exports and expected values
//!
//! No expected value comes from `aegis-qr`'s own output:
//! - **BCR-2020-015** (`papers/bcr-2020-015-account.md`, seed `shield group
//!   erode awake lock sausage cash glare wave crew flame glove`): published
//!   `ur:crypto-account` string, master fingerprint `37b5eed4`, and the four
//!   published single-key `pkh` / `sh(wpkh)` / `wpkh` / `tr` `xpub` descriptors,
//!   plus the unpacked 78-byte BIP 32 fields of its `m/84'/0'/0'` and
//!   `m/86'/0'/0'` keys for `crypto-output` and `crypto-hdkey` / `hdkey`.
//! - **BCR-2023-019** (`papers/bcr-2023-019-account-descriptor.md`): published
//!   `ur:account-descriptor` v2 string for the same seed (`37b5eed4`), and its
//!   `wpkh(@0/<0;1>/*)` / `tr(@0/<0;1>/*)` templates for `output-descriptor`.
//! - **BIP 84** (`bip-0084.mediawiki`, mnemonic `abandon ... about`): master
//!   fingerprint `73c5da0a`, account 0 `zpub6rFR7y4Q...` (unpacked outside Rust
//!   via BIP 32 Base58Check to its 78-byte fields and mainnet `0488b21e`
//!   `xpub6CatWdiZ...`), used as the independent second account when mixing
//!   frames of two exports.
//! - **Coldcard descriptor-export documentation** (master fingerprint
//!   `0f056943`, as in `tests/bbqr_text.rs`): `wpkh([0f056943/84h/0h/0h]xpub6CaWSt.../<0;1>/*)#l07d6h6y`
//!   and its two-line `/0/*` (`#zl0q84rp`) + `/1/*` (`#nt2p6qne`) form, encoded
//!   into BBQr `HU`, `2U` and `ZU` outside Rust with Python's `zlib`
//!   (`wbits = -10`) and `base64.b32encode` following `tests/data/gen_bbqr_vectors.py`.
//! - **BIP 380** (`bip-0380.mediawiki`): descriptor checksum specification
//!   (`wpkh(@0/<0;1>/*)#tjn2smvh` and BIP 84 `73c5da0a` `#qf45pmyh`, `#afwvtk2s`,
//!   `#vatdkr6g`, computed outside Rust from BIP 380's `descsum_create`).
//!
//! ## What is tried in full vs sampled
//!
//! To keep debug execution well under 30 seconds (~4–9 s) while deterministic:
//! - **Tried in full:**
//!   - Every 1-character deletion (`0..len`) on every single-frame export and on
//!     every frame of every multi-frame series.
//!   - Every adjacent neighbour swap (`(i, i + 1)` for `0..len - 1`) on every
//!     single-frame export and on every frame of every multi-frame series.
//!   - Every trailing truncation (`0..len`, cutting the end off from 1 character
//!     down to empty) on every single-frame export and on every frame of every
//!     multi-frame series.
//!   - Full payload-alphabet single-character sweeps on single-frame BBQr `HU`
//!     (all 15 other upper-case hex digits at every payload byte), single-frame
//!     BBQr `ZU` (all 31 other Base32 digits at every payload byte), and
//!     unchecksummed descriptor / bare-key BBQr `HU` exports.
//!   - Every single-frame repetition, every 1-frame drop, every 2-frame drop,
//!     every cyclic rotation, every adjacent frame swap, every single-slot
//!     cross-export frame replacement, and all `2^3 - 2 = 6` 3-frame cross-export
//!     BBQr splicing masks.
//! - **Sampled deterministically (fixed [`Xoshiro256`] seeds):**
//!   - On UR frames and multi-frame BBQr `2U` / `ZU` / `HU` frames, 4 distinct
//!     replacement characters at *every* character index `0..len` (one next
//!     in-alphabet character, one PRNG-chosen in-alphabet character, one
//!     ASCII-case toggle or structural delimiter, and one PRNG-chosen
//!     out-of-alphabet / punctuation character, plus multi-byte UTF-8 spot
//!     replacements).
//!   - 16 Fisher-Yates frame permutations per multi-frame export and 16 random
//!     interleaved cross-export frame mixes per multipart UR pair.

use aegis_qr::account::{
    bare_key_script, bip380_descriptor_checksum, decode_single_account, AccountError,
    AccountProgress, AccountScanner, AccountScript, CoinNetwork, EnrolledAccount,
    EnrolledDescriptor,
};
use aegis_qr::bbqr::{BbqrDecoder, BbqrError, FileType};
use aegis_qr::cbor::{
    write_array_head, write_bool, write_bytes, write_map_head, write_tag, write_text, write_uint,
};
use aegis_qr::text::hex_decode;
use aegis_qr::ur::{self, UrEncoder};
use aegis_qr::xoshiro::Xoshiro256;
use sha2::{Digest, Sha256};

const HARDENED: u32 = 0x8000_0000;

/// BCR-2020-015 official `ur:crypto-account` vector (7 descriptors, master fp `37b5eed4`).
const BCR_2020_015_CRYPTO_ACCOUNT_UR: &str =
    "ur:crypto-account/oeadcyemrewytyaolttaadeetaadmutaaddloxaxhdclaxwmfmdeiamecsdsemgtvsjzcncygrkowtrontzschgezokstswkkscfmklrtauteyaahdcxiehfonurdppfyntapejpproypegrdawkgmaewejlsfdtsrfybdehcaflmtrlbdhpamtaaddyoeadlncsdwykaeykaeykaocyemrewytyaycynlytsnyltaadeetaadmhtaadmwtaaddloxaxhdclaostvelfemdyynwydwyaievosrgmambklovabdgypdglldvespsthysadamhpmjeinaahdcxntdllnaaeykoytdacygegwhgjsiyonpywmcmrpwphsvodsrerozsbyaxluzcoxdpamtaaddyoeadlncsehykaeykaeykaocyemrewytyaycypdbskeuytaadeetaadmwtaaddloxaxhdclaxzcfxeegdrpmogrgwkbzctlttweadkiengrwlhtprremouoluutqdpfbncedkynfhaahdcxjpwevdeogthttkmeswzcolcpsaahcfnshkhtehytclmnteatmoteadtlwynnftloamtaaddyoeadlncsghykaeykaeykaocyemrewytyaycybthlvytstaadeetaadmhtaadnytaaddloxaxhdclaxhhsnhdrpftdwuocntilydibehnecmovdfekpjkclcslasbhkpawsaddmcmmnahnyaahdcxlotedtndfymyltclhlmtpfsadscnhtztaolbnnkistaedegwfmmedreetnwmcycnamtaaddyoeadlfcsdpykaocyemrewytyaycyemrewytytaadeetaadmhtaadmetaadnytaaddloxaxhdclaxdwkswmztpytnswtsecnblfbayajkdldeclqzzolrsnhljedsgminetytbnahatbyaahdcxkkguwsvyimjkvwteytwztyswvendtpmncpasfrrylprnhtkblndrgrmkoyjtbkrpamtaaddyoeadlocsdyykaeykaeykadykaocyemrewytyaycyhkrpnddrtaadeetaadmetaadnytaaddloxaxhdclaohnhffmvsbndslrfgclpfjejyatbdpebacnzokotofxntaoemvskpaowmryfnotfgaahdcxdlnbvecentssfsssgylnhkrstoytecrdlyadrekirfaybglahltalsrfcaeerobwamtaaddyoeadlocsdyykaeykaeykaoykaocyemrewytyaycyhkrpnddrtaadeetaadnltaaddloxaxhdclaorkrhkeytwsoykorletwstbwycagtbsotmeptjkesgwrfcmveskvdmngujzttgtdpaahdcxgrfgmuvyylmwcxjtttechplslgoegagaptdniatidmhdmebdwfryfsnsdkcplyvaamtaaddyoeadlncshfykaeykaeykaocyemrewytyaycytostatbngmdavolk";

/// BCR-2023-019 official `ur:account-descriptor` v2 vector (master fp `37b5eed4`).
const BCR_2023_019_ACCOUNT_DESCRIPTOR_UR: &str =
    "ur:account-descriptor/oeadcyemrewytyaolttantjyoeadiojojeisdefzdydtaolytantjloxaxhdclaxwmfmdeiamecsdsemgtvsjzcncygrkowtrontzschgezokstswkkscfmklrtauteyaahdcxiehfonurdppfyntapejpproypegrdawkgmaewejlsfdtsrfybdehcaflmtrlbdhpamtantjooeadlncsdwykaeykaeykaocyemrewytyaycynlytsnyltantjyoeadjzjkisdektjojeisdefzdydtdtaolytantjloxaxhdclaostvelfemdyynwydwyaievosrgmambklovabdgypdglldvespsthysadamhpmjeinaahdcxntdllnaaeykoytdacygegwhgjsiyonpywmcmrpwphsvodsrerozsbyaxluzcoxdpamtantjooeadlncsehykaeykaeykaocyemrewytyaycypdbskeuytantjyoeadisktjojeisdefzdydtaolytantjloxaxhdclaxzcfxeegdrpmogrgwkbzctlttweadkiengrwlhtprremouoluutqdpfbncedkynfhaahdcxjpwevdeogthttkmeswzcolcpsaahcfnshkhtehytclmnteatmoteadtlwynnftloamtantjooeadlncsghykaeykaeykaocyemrewytyaycybthlvytstantjyoeadjojkisdeiajljkiniojtihjpdefzdydtdtaolytantjloxaxhdclaxhhsnhdrpftdwuocntilydibehnecmovdfekpjkclcslasbhkpawsaddmcmmnahnyaahdcxlotedtndfymyltclhlmtpfsadscnhtztaolbnnkistaedegwfmmedreetnwmcycnamtantjooeadlfcsdpykaocyemrewytyaycyemrewytytantjyoeadkpjkisdektjkisdeiajljkiniojtihjpdefzdydtdtdtaolytantjloxaxhdclaxdwkswmztpytnswtsecnblfbayajkdldeclqzzolrsnhljedsgminetytbnahatbyaahdcxkkguwsvyimjkvwteytwztyswvendtpmncpasfrrylprnhtkblndrgrmkoyjtbkrpamtantjooeadlocsdyykaeykaeykadykaocyemrewytyaycyhkrpnddrtantjyoeadjsktjkisdeiajljkiniojtihjpdefzdydtdtaolytantjloxaxhdclaohnhffmvsbndslrfgclpfjejyatbdpebacnzokotofxntaoemvskpaowmryfnotfgaahdcxdlnbvecentssfsssgylnhkrstoytecrdlyadrekirfaybglahltalsrfcaeerobwamtantjooeadlocsdyykaeykaeykaoykaocyemrewytyaycyhkrpnddrtantjyoeadiyjyjpdefzdydtaolytantjloxaxhdclaorkrhkeytwsoykorletwstbwycagtbsotmeptjkesgwrfcmveskvdmngujzttgtdpaahdcxgrfgmuvyylmwcxjtttechplslgoegagaptdniatidmhdmebdwfryfsnsdkcplyvaamtantjooeadlncshfykaeykaeykaocyemrewytyaycytostatbnyadleoeh";

/// BCR-2020-007 Test Vector 1: master private key (used to verify recovery after completed-but-refused CBOR).
const BCR_2020_007_MASTER_XPRV_UR: &str =
    "ur:hdkey/otadykaxhdclaevswfdmjpfswpwkahcywspsmndwmusoskprbbehetchsnpfcybbmwrhchspfxjeecaahdcxltfszmlyrtdlgmhfcnzcctvwcmkbpsftgonbgauefsehgrqzdmvodizmweemtlaybakiylat";

// Published BCR-2020-015 single-key xpubs for seed `37b5eed4`.
const BCR_XPUB_44: &str =
    "xpub6CnQkivUEH9bSbWVWfDLCtigKKgnSWGaVSRyCbN2QNBJzuvHT1vUQpgSpY1NiVvoeNEuVwk748Cn9G3NtbQB1aGGsEL7aYEnjVWgjj9tefu";
const BCR_XPUB_49: &str =
    "xpub6CtR1iF4dZPkEyXDwVf3HE74tSwXNMcHtBzX4gwz2UnPhJ54Jz5unHx2syYCCDkvVUmsmoYTmcaHXe1wJppvct4GMMaN5XAbRk7yGScRSte";
const BCR_XPUB_84: &str =
    "xpub6BkU445MSEBXbPjD3g2c2ch6mn8yy1SXXQUM7EwjgYiq6Wt1NDwDZ45npqWcV8uQC5oi2gHuVukoCoZZyT4HKq8EpotPMqGqxdZRuapCQ23";
const BCR_XPUB_86: &str =
    "xpub6DAvL2L5bgGSpDygSQUDpjwE47saoMk2rSRtYhN7Dma7HvnFLTXNrcSC1AmEN8G2SCD958bUwgc6Bew4sAFa2kqYynF8Rmu6P5jMt2FDPtm";

// Unpacked 78-byte BIP 32 fields of `BCR_XPUB_84` and `BCR_XPUB_86` (BCR-2020-015).
const BCR_MASTER_FP: u32 = 0x37b5_eed4;
const BCR_BIP84_PUB_HEX: &str =
    "03fd433450b6924b4f7efdd5d1ed017d364be95ab2b592dc8bddb3b00c1c24f63f";
const BCR_BIP84_CC_HEX: &str = "72ede7334d5acf91c6fda622c205199c595a31f9218ed30792d301d5ee9e3a88";
const BCR_BIP84_PFP: u32 = 0x0d5d_e1d7;

const BCR_BIP86_PUB_HEX: &str =
    "02bbb97cf9efa176b738efd6ee1d4d0fa391a973394fbc16e4c5e78e536cd14d2d";
const BCR_BIP86_CC_HEX: &str = "4b4693e1f794206ed1355b838da24949a92b63d02e58910bf3bd3d9c242281e6";
const BCR_BIP86_PFP: u32 = 0xcec7_070c;

// Published BIP 84 specification test vector (`abandon...about`, account 0, master fp `73c5da0a`).
const BIP84_SPEC_MASTER_FP: u32 = 0x73c5_da0a;
const BIP84_SPEC_ZPUB: &str =
    "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const BIP84_SPEC_XPUB: &str =
    "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
const BIP84_SPEC_PUB_HEX: &str =
    "02707a62fdacc26ea9b63b1c197906f56ee0180d0bcf1966e1a2da34f5f3a09a9b";
const BIP84_SPEC_CC_HEX: &str = "4a53a0ab21b9dc95869c4e92a161194e03c0ef3ff5014ac692f433c4765490fc";
const BIP84_SPEC_PFP: u32 = 0x7ef3_2bdb;

// Published Coldcard documentation descriptor examples (`0f056943`, as in `tests/bbqr_text.rs`).
const CC_MASTER_FP: [u8; 4] = [0x0f, 0x05, 0x69, 0x43];
const CC_XPUB_84: &str =
    "xpub6CaWStGvcXqM8BH3Grg4Ae1SrRhXPN67Sr3HJoEZLmz51QaR9a7wSD5gRBVtTSH7mKsfoAEScB8jRPsWX1VBayBFYKUNwG7JqhWczbq4U99";

const WPKH_COMBINED: &str = "wpkh([0f056943/84h/0h/0h]xpub6CaWStGvcXqM8BH3Grg4Ae1SrRhXPN67Sr3HJoEZLmz51QaR9a7wSD5gRBVtTSH7mKsfoAEScB8jRPsWX1VBayBFYKUNwG7JqhWczbq4U99/<0;1>/*)#l07d6h6y";
const WPKH_TWO_LINE: &str = "wpkh([0f056943/84h/0h/0h]xpub6CaWStGvcXqM8BH3Grg4Ae1SrRhXPN67Sr3HJoEZLmz51QaR9a7wSD5gRBVtTSH7mKsfoAEScB8jRPsWX1VBayBFYKUNwG7JqhWczbq4U99/0/*)#zl0q84rp\n\
wpkh([0f056943/84h/0h/0h]xpub6CaWStGvcXqM8BH3Grg4Ae1SrRhXPN67Sr3HJoEZLmz51QaR9a7wSD5gRBVtTSH7mKsfoAEScB8jRPsWX1VBayBFYKUNwG7JqhWczbq4U99/1/*)#nt2p6qne";

// BBQr `U` series generated with Python's `zlib` (`wbits = -10`) and `base64.b32encode`
// from Coldcard's `0f056943` examples (`tests/bbqr_text.rs`).
const WPKH_COMBINED_H_1: &[&str] = &[
    "B$HU010077706B68285B30663035363934332F3834682F30682F30685D7870756236436157537447766358714D38424833477267344165315372526858504E3637537233484A6F455A4C6D7A3531516152396137775344356752425674545348376D4B73666F4145536342386A525073575831564261794246594B554E7747374A716857637A6271345539392F3C303B313E2F2A29236C30376436683679",
];

const WPKH_COMBINED_2_3: &[&str] = &[
    "B$2U0300O5YGW2BILMYGMMBVGY4TIMZPHA2GQLZQNAXTA2C5PBYHKYRWINQVOU3UI53GGWDRJU4EESBTI5ZGONCBMUYVG4SSNBMFATRWG5JXEM2I",
    "B$2U0301JJXUKWSMNV5DKMKRMFJDSYJXO5JUINLHKJBFM5CUKNEDO3KLONTG6QKFKNRUEODKKJIHGV2YGFLEEYLZIJDFSS2VJZ3UON2KOFUFOY32",
    "B$2U0302MJYTIVJZHEXTYMB3GE7C6KRJENWDAN3EGZUDM6I",
];

const WPKH_COMBINED_Z_1: &[&str] = &[
    "B$ZU0100CXBNWCUCGAAABUEP5GSXU4KD3UOELYGKCQW3CLJPCU62RJNDCKXWL6XV2HQ7JVKTJQXSAAZKEKFCY2MKSDAP75K3XUJ3JDSD32MZ6NFK64NLKZFTZEK72DTZYNCOJOII6NDLN3GSHDXYUUMFQ6MJCGHXPSR6NDAG3WIVXODQ3KWNIDM6KLW4DPBWRRQEBY4BNZHY537WE23GWENGMNJCWPRB2IJCZYCKTLHSML4AN5EKBYIH",
];

const WPKH_TWO_H_3: &[&str] = &[
    "B$HU030077706B68285B30663035363934332F3834682F30682F30685D7870756236436157537447766358714D38424833477267344165315372526858504E3637537233484A6F455A4C6D7A3531516152396137775344356752425674545348376D4B73666F4145536342386A525073575831564261794246594B55",
    "B$HU03014E7747374A716857637A6271345539392F302F2A29237A6C3071383472700A77706B68285B30663035363934332F3834682F30682F30685D7870756236436157537447766358714D38424833477267344165315372526858504E3637537233484A6F455A4C6D7A3531516152396137775344356752425674",
    "B$HU0302545348376D4B73666F4145536342386A525073575831564261794246594B554E7747374A716857637A6271345539392F312F2A29236E74327036716E65",
];

const WPKH_TWO_2_1: &[&str] = &[
    "B$2U0100O5YGW2BILMYGMMBVGY4TIMZPHA2GQLZQNAXTA2C5PBYHKYRWINQVOU3UI53GGWDRJU4EESBTI5ZGONCBMUYVG4SSNBMFATRWG5JXEM2IJJXUKWSMNV5DKMKRMFJDSYJXO5JUINLHKJBFM5CUKNEDO3KLONTG6QKFKNRUEODKKJIHGV2YGFLEEYLZIJDFSS2VJZ3UON2KOFUFOY32MJYTIVJZHEXTALZKFERXU3BQOE4DI4TQBJ3XA23IFBNTAZRQGU3DSNBTF44DI2BPGBUC6MDILV4HA5LCGZBWCV2TORDXMY2YOFGTQQSIGNDXEZZUIFSTCU3SKJUFQUCOGY3VG4RTJBFG6RK2JRWXUNJRKFQVEOLBG53VGRBVM5JEEVTUKRJUQN3NJNZWM32BIVJWGQRYNJJFA42XLAYVMQTBPFBEMWKLKVHHORZXJJYWQV3DPJRHCNCVHE4S6MJPFIUSG3TUGJYDM4LOMU",
];

const WPKH_TWO_Z_3: &[&str] = &[
    "B$ZU0300ZXHESDUCGAAABQF337YKEXTIUUWD2USFBAUMCVQWGUPIBMCEMUU2AKFPG76MEZA6GBB7GKAWK6IACSOGJAKFIVAIMBZPWNFP",
    "B$ZU0301LDPEIAPLRV3RF4UDJJGNC2DTUSSZBNNUBBOUOVSYFONFNLK763SSRQLDIRY2IDDMFPSZJ6H5RGMUU2LXLGW6SLBB5KO3UXIQ",
    "B$ZU0302IKPUIX5SHPNZ4MYYRLCYWIAZMOHDZDAFECWJN47RBG4IVWTGG36EWC2OVWVF6NZSV7JB6",
];

// Second independent BBQr `U` series generated outside Rust with Python's `zlib` (`wbits = -10`)
// and `base64.b32encode` from BIP 84's official test vector (`73c5da0a`, `xpub6CatWdiZ...`),
// matching the 3-frame `B$2U03` (104 chars), `B$HU03` (240 chars) and `B$ZU03` (96 chars) layouts.
const BIP84_COMBINED_2_3: &[&str] = &[
    "B$2U0300O5YGW2BILM3TGYZVMRQTAYJPHA2GQLZQNAXTA2C5PBYHKYRWINQXIV3ENFNGS33ENVKWKVCEOA4EYVBVN5ZDQ3TNMJFU4Y3VPF3HUN2X",
    "B$2U0301PFVXGVSGNNFUENCSJB3UGRBTLB4XK5SQIVRHM4KBKFMTG4SBKBZWQV3DJVGG6UBSMZGUMTKLJBIEUNC2MVNFQWKWKVUEY5RRKZGXE2SQ",
    "B$2U0302IM3VAVZWKYXTYMB3GE7C6KRJENYWMNBVOBWXS2A",
];

const BIP84_TWO_H_3: &[&str] = &[
    "B$HU030077706B68285B37336335646130612F3834682F30682F30685D78707562364361745764695A696F646D5565544470384C54356F72386E6D624B4E637579767A3757796B7356466B4B423452487743443358797576504562767141515933724150736857634D4C6F5032664D464D4B48504A345A655A585956",
    "B$HU030155684C7631564D726A504337505736562F302F2A292361667776746B32730A77706B68285B37336335646130612F3834682F30682F30685D78707562364361745764695A696F646D5565544470384C54356F72386E6D624B4E637579767A3757796B7356466B4B4234524877434433587975765045627671",
    "B$HU030241515933724150736857634D4C6F5032664D464D4B48504A345A655A58595655684C7631564D726A504337505736562F312F2A2923766174646B723667",
];

const BIP84_TWO_Z_3: &[&str] = &[
    "B$ZU0300ZXHESDUCGAAABQF337YKEXWKBZLQICIRGDKUACYYB5SRG3AQMRU4LVY3P5QTEDYY33JXU46V4VOC3CCAQCQ5IQHYXG67WOOT",
    "B$ZU0301FQZODISJTOXGRIZSWR54GD6VNYYJ43PGTXZHSYI7DUXXIRAO6X3MVRPFSYW4PS6M4AQWGL7TTTEIGCOHDLTYDX2BVEFJZQDT",
    "B$ZU03024FIUTSZUJZIFJ62MITA7BAEWB2YYNAAAO3NTLKJYTOUDJLXYX62MIX4LSGU2BA3W74BA",
];

// ------------------------------------------------ Expected accounts (from specs)

fn expected_bcr_bundle_account() -> EnrolledAccount {
    let fp = BCR_MASTER_FP.to_be_bytes();
    let mk = |script: AccountScript, purpose: u32, xpub: &str| EnrolledDescriptor {
        script,
        network: CoinNetwork::Mainnet,
        master_fingerprint: fp,
        account_path: vec![purpose | HARDENED, HARDENED, HARDENED],
        xpub: xpub.to_string(),
    };
    EnrolledAccount {
        master_fingerprint: fp,
        descriptors: vec![
            mk(AccountScript::P2pkh, 44, BCR_XPUB_44),
            mk(AccountScript::P2shP2wpkh, 49, BCR_XPUB_49),
            mk(AccountScript::P2wpkh, 84, BCR_XPUB_84),
            mk(AccountScript::P2tr, 86, BCR_XPUB_86),
        ],
    }
}

fn expected_single_account(
    fp: u32,
    script: AccountScript,
    purpose: u32,
    xpub: &str,
) -> EnrolledAccount {
    let master_fingerprint = fp.to_be_bytes();
    EnrolledAccount {
        master_fingerprint,
        descriptors: vec![EnrolledDescriptor {
            script,
            network: CoinNetwork::Mainnet,
            master_fingerprint,
            account_path: vec![purpose | HARDENED, HARDENED, HARDENED],
            xpub: xpub.to_string(),
        }],
    }
}

// ------------------------------------------------ Canonical CBOR builders from spec fields

#[allow(clippy::too_many_arguments)]
fn build_hdkey_map(
    pub_hex: &str,
    cc_hex: &str,
    purpose: u32,
    coin: u32,
    account: u32,
    master_fp: u32,
    parent_fp: u32,
    keypath_tag: u64,
    include_multipath_children: bool,
) -> Vec<u8> {
    let pubkey = hex_decode(pub_hex).unwrap();
    let cc = hex_decode(cc_hex).unwrap();
    let mut out = Vec::new();
    write_map_head(&mut out, if include_multipath_children { 5 } else { 4 });
    write_uint(&mut out, 3);
    write_bytes(&mut out, &pubkey);
    write_uint(&mut out, 4);
    write_bytes(&mut out, &cc);
    write_uint(&mut out, 6);
    write_tag(&mut out, keypath_tag);
    write_map_head(&mut out, 3);
    write_uint(&mut out, 1);
    write_array_head(&mut out, 6);
    write_uint(&mut out, u64::from(purpose));
    write_bool(&mut out, true);
    write_uint(&mut out, u64::from(coin));
    write_bool(&mut out, true);
    write_uint(&mut out, u64::from(account));
    write_bool(&mut out, true);
    write_uint(&mut out, 2);
    write_uint(&mut out, u64::from(master_fp));
    write_uint(&mut out, 3);
    write_uint(&mut out, 3);
    if include_multipath_children {
        write_uint(&mut out, 7);
        write_tag(&mut out, keypath_tag);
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
    }
    write_uint(&mut out, 8);
    write_uint(&mut out, u64::from(parent_fp));
    out
}

fn build_v1_crypto_output_cbor(script_tag: u64, hdkey_map: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_tag(&mut out, 308);
    write_tag(&mut out, script_tag);
    write_tag(&mut out, 303);
    out.extend_from_slice(hdkey_map);
    out
}

fn build_v2_output_descriptor_cbor(source: &str, hdkey_map: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_tag(&mut out, 40308);
    write_map_head(&mut out, 2);
    write_uint(&mut out, 1);
    write_text(&mut out, source);
    write_uint(&mut out, 2);
    write_array_head(&mut out, 1);
    write_tag(&mut out, 40303);
    out.extend_from_slice(hdkey_map);
    out
}

fn build_v1_crypto_account_cbor(master_fp: u32, v1_output: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_map_head(&mut out, 2);
    write_uint(&mut out, 1);
    write_uint(&mut out, u64::from(master_fp));
    write_uint(&mut out, 2);
    write_array_head(&mut out, 1);
    out.extend_from_slice(v1_output);
    out
}

fn build_v2_account_descriptor_cbor(master_fp: u32, v2_od: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_tag(&mut out, 40311);
    write_map_head(&mut out, 2);
    write_uint(&mut out, 1);
    write_uint(&mut out, u64::from(master_fp));
    write_uint(&mut out, 2);
    write_array_head(&mut out, 1);
    out.extend_from_slice(v2_od);
    out
}

// ------------------------------------------------ Damage tallies & operators

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    tried: usize,
    refused: usize,
    unfinished: usize,
    unchanged: usize,
    passed_unseen: usize,
}

impl Counts {
    fn record_refused(&mut self) {
        self.tried += 1;
        self.refused += 1;
    }

    fn record_unfinished(&mut self) {
        self.tried += 1;
        self.unfinished += 1;
    }

    fn record_unchanged(&mut self) {
        self.tried += 1;
        self.unchanged += 1;
    }

    fn record_passed_unseen(&mut self) {
        self.tried += 1;
        self.passed_unseen += 1;
    }
}

/// Produce 4 distinct replacement characters for `orig`, covering in-alphabet
/// edits, ASCII case flips, and out-of-alphabet / delimiter characters using a
/// deterministic `Xoshiro256` stream.
fn four_replacements(orig: u8, alphabet: &[u8], rng: &mut Xoshiro256) -> [char; 4] {
    let next_in_alpha = match alphabet.iter().position(|&b| b == orig) {
        Some(idx) => alphabet[(idx + 1) % alphabet.len()],
        None => alphabet[(rng.next_int(0, alphabet.len() as u64)) as usize],
    };
    let mut rand_in_alpha = alphabet[(rng.next_int(0, alphabet.len() as u64)) as usize];
    if rand_in_alpha == orig || rand_in_alpha == next_in_alpha {
        rand_in_alpha = alphabet[(alphabet
            .iter()
            .position(|&b| b == next_in_alpha)
            .unwrap_or(0)
            + 7)
            % alphabet.len()];
    }
    let case_or_delim = if orig.is_ascii_lowercase() {
        orig.to_ascii_uppercase()
    } else if orig.is_ascii_uppercase() {
        orig.to_ascii_lowercase()
    } else if orig != b'/' {
        b'/'
    } else {
        b'-'
    };
    const PUNCT: &[u8] = b"0189zZ:/-$#!\n ";
    let mut bad = PUNCT[(rng.next_int(0, PUNCT.len() as u64)) as usize];
    if bad == orig || bad == next_in_alpha || bad == rand_in_alpha || bad == case_or_delim {
        bad = if orig == b'!' { b'?' } else { b'!' };
    }
    [
        next_in_alpha as char,
        rand_in_alpha as char,
        case_or_delim as char,
        bad as char,
    ]
}

/// Generate all single-string damaged copies of an ASCII QR frame:
/// - 4 character substitutions at every position `0..len` (+ 3 multi-byte UTF-8 replacements),
/// - 1-character drop at every position `0..len` (tried in full),
/// - neighbour swap at every `(i, i + 1)` for `0..len - 1` (tried in full),
/// - end cut-off at every prefix length `0..len` (tried in full).
fn single_string_damages(frame: &str, alphabet: &[u8], seed: &[u8]) -> Vec<String> {
    assert!(frame.is_ascii(), "published QR frame must be ASCII");
    let bytes = frame.as_bytes();
    let len = bytes.len();
    let mut rng = Xoshiro256::from_seed(seed);
    let mut out = Vec::with_capacity(len * 7 + 4);

    // 1. Change each character to 4 distinct others.
    for (i, &orig_byte) in bytes.iter().enumerate() {
        for rep in four_replacements(orig_byte, alphabet, &mut rng) {
            if rep as u32 != u32::from(orig_byte) {
                let mut s = String::with_capacity(len + 3);
                s.push_str(&frame[..i]);
                s.push(rep);
                s.push_str(&frame[i + 1..]);
                out.push(s);
            }
        }
    }
    // Spot-check multi-byte UTF-8 replacements at start, middle and end so char-boundary
    // handling is exercised alongside ASCII edits.
    for pos in [0, len / 2, len - 1] {
        let mut s = String::with_capacity(len + 4);
        s.push_str(&frame[..pos]);
        s.push('\u{00e9}');
        s.push_str(&frame[pos + 1..]);
        out.push(s);
    }

    // 2. Drop a character at every position `0..len` (in full).
    for i in 0..len {
        let mut s = String::with_capacity(len - 1);
        s.push_str(&frame[..i]);
        s.push_str(&frame[i + 1..]);
        out.push(s);
    }

    // 3. Swap two neighbours at every `(i, i + 1)` (in full).
    for i in 0..len.saturating_sub(1) {
        let mut b = bytes.to_vec();
        b.swap(i, i + 1);
        out.push(String::from_utf8(b).unwrap());
    }

    // 4. Cut the end off at every prefix length `0..len` (in full, including empty `""`).
    for cut in 0..len {
        out.push(frame[..cut].to_string());
    }

    out
}

/// Generate damaged multi-frame copies from `frames` and a second multipart export `other`:
/// - Every single-string damage (substitutions, 1-char drops, neighbour swaps, end cuts)
///   applied to each frame `k` while keeping the other frames intact;
/// - Repeating each frame immediately and at the end;
/// - Dropping every single frame (`0..n`), every pair of frames (`0 <= i < j < n`),
///   and every proper prefix `1..n`;
/// - Reordering frames (reverse, cyclic rotations, adjacent frame swaps, and 16
///   deterministic Fisher-Yates shuffles);
/// - Mixing frames of two different multipart exports (replacing each slot `0..n` with a
///   frame from `other`, interleaving `frames` and `other`, all 6 non-trivial masks when
///   `n == 3`, and 16 deterministic mixed subsets starting with `frames[0]` or `other[0]`
///   interleaved before either export could finish unmixed).
fn multi_frame_damages(
    frames: &[String],
    other: &[String],
    alphabet: &[u8],
    seed: &[u8],
) -> Vec<Vec<String>> {
    let n = frames.len();
    assert!(n >= 2, "multipart series must have at least 2 frames");
    assert!(
        other.len() >= 2,
        "second export for mixing must also be multipart"
    );
    let mut out: Vec<Vec<String>> = Vec::new();

    // Per-frame character-level damages across every frame in the series.
    for (k, f) in frames.iter().enumerate() {
        let mut sub_seed = seed.to_vec();
        sub_seed.push(k as u8);
        for bad_frame in single_string_damages(f, alphabet, &sub_seed) {
            let mut seq = frames.to_vec();
            seq[k] = bad_frame;
            out.push(seq);
        }
    }

    // Repeat each frame immediately (`[.., f_k, f_k, ..]`) and appended at the end.
    for k in 0..n {
        let mut dup_inline = Vec::with_capacity(n + 1);
        dup_inline.extend_from_slice(&frames[..=k]);
        dup_inline.push(frames[k].clone());
        dup_inline.extend_from_slice(&frames[k + 1..]);
        out.push(dup_inline);

        let mut dup_tail = frames.to_vec();
        dup_tail.push(frames[k].clone());
        out.push(dup_tail);
    }

    // Drop every single frame (in full) and every pair of frames (in full).
    for i in 0..n {
        let mut seq = frames.to_vec();
        seq.remove(i);
        out.push(seq);
    }
    for i in 0..n {
        for j in (i + 1)..n {
            let seq: Vec<String> = frames
                .iter()
                .enumerate()
                .filter(|&(idx, _)| idx != i && idx != j)
                .map(|(_, f)| f.clone())
                .collect();
            if !seq.is_empty() {
                out.push(seq);
            }
        }
    }
    // Truncated frame sequences `frames[..cut]`.
    for cut in 1..n {
        out.push(frames[..cut].to_vec());
    }

    // Reorder frames: reverse, cyclic rotations, adjacent swaps, and 16 PRNG shuffles.
    let mut rev = frames.to_vec();
    rev.reverse();
    out.push(rev);
    for rot in 1..n {
        let mut r = frames.to_vec();
        r.rotate_left(rot);
        out.push(r);
    }
    for i in 0..(n - 1) {
        let mut sw = frames.to_vec();
        sw.swap(i, i + 1);
        out.push(sw);
    }
    let mut rng = Xoshiro256::from_seed(seed);
    for _ in 0..16 {
        let mut shuf = frames.to_vec();
        for i in (1..n).rev() {
            let j = rng.next_int(0, (i + 1) as u64) as usize;
            shuf.swap(i, j);
        }
        out.push(shuf);
    }

    // Mix frames of two different multipart exports:
    // 1. Single-slot replacement of frame `k` with `other[k % other.len()]` and `other[0]`.
    for k in 0..n {
        let mut m1 = frames.to_vec();
        m1[k] = other[k % other.len()].clone();
        out.push(m1);

        let mut m2 = frames.to_vec();
        m2[k] = other[0].clone();
        out.push(m2);
    }
    // 2. When both exports have 3 frames, test all `2^3 - 2 = 6` non-trivial bitmasks.
    if n == 3 && other.len() == 3 {
        for mask in 1..7usize {
            let seq: Vec<String> = (0..3)
                .map(|i| {
                    if (mask >> i) & 1 == 1 {
                        other[i].clone()
                    } else {
                        frames[i].clone()
                    }
                })
                .collect();
            out.push(seq);
        }
    }
    // 3. Interleave `frames` and `other` (`A0, B0, A1, B1, ...` and `B0, A0, A1, ...`).
    let mut inter_ab = Vec::with_capacity(n + other.len());
    for i in 0..n.max(other.len()) {
        if i < n {
            inter_ab.push(frames[i].clone());
        }
        if i < other.len() {
            inter_ab.push(other[i].clone());
        }
    }
    out.push(inter_ab);

    let mut b_then_a = vec![other[0].clone()];
    b_then_a.extend_from_slice(frames);
    out.push(b_then_a);

    // 4. 16 deterministic random mixes ensuring frames from *both* exports appear within the
    //    first two positions (before either `>= 2`-frame series can complete unmixed on its own).
    for trial in 0..16 {
        let mut seq = Vec::with_capacity(n);
        if trial % 2 == 0 {
            seq.push(frames[0].clone());
            seq.push(other[1 % other.len()].clone());
        } else {
            seq.push(other[0].clone());
            seq.push(frames[1 % n].clone());
        }
        for i in 2..n {
            if rng.next_int(0, 2) == 0 {
                seq.push(frames[i].clone());
            } else {
                seq.push(other[i % other.len()].clone());
            }
        }
        out.push(seq);
    }

    out
}

fn check_account_scanner_sequence(
    seq: &[String],
    expected: &EnrolledAccount,
    counts: &mut Counts,
    form_name: &str,
) {
    let mut scanner = AccountScanner::new();
    for frame in seq {
        match scanner.receive(frame) {
            Ok(AccountProgress::Complete(got)) => {
                assert_eq!(
                    &got, expected,
                    "{form_name}: damaged frames produced a DIFFERENT account!\nchanged sequence: {seq:?}\nexpected: {expected:?}\ngot: {got:?}"
                );
                counts.record_unchanged();
                return;
            }
            Ok(AccountProgress::Incomplete { .. }) => {}
            Err(_) => {
                counts.record_refused();
                return;
            }
        }
    }
    counts.record_unfinished();
}

// ------------------------------------------------ Downstream text-descriptor checks (§4.1 / §4.5)

/// Decoded 78-byte BIP 32 extended public key verified with SHA-256d Base58Check
/// and `k256` secp256k1 point decompression, mirroring `aegis-check::Xpub::parse`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CheckedXpub {
    version: [u8; 4],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: [u8; 32],
    key: [u8; 33],
}

fn parse_checked_xpub(s: &str) -> Result<(CheckedXpub, CoinNetwork), &'static str> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if s.is_empty() || s.len() > 120 {
        return Err("xpub length");
    }
    let mut acc: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let digit = ALPHABET
            .iter()
            .position(|&b| b == c)
            .ok_or("non-Base58 char")? as u32;
        let mut carry = digit;
        for byte in &mut acc {
            carry += u32::from(*byte) * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            acc.push(carry as u8);
            carry >>= 8;
        }
    }
    let leading = s.bytes().take_while(|&b| b == b'1').count();
    if leading + acc.len() != 82 {
        return Err("decoded Base58 length != 82");
    }
    let mut raw = [0u8; 82];
    for (dst, &src) in raw[leading..].iter_mut().zip(acc.iter().rev()) {
        *dst = src;
    }
    let h1 = Sha256::digest(&raw[..78]);
    let h2 = Sha256::digest(h1);
    if raw[78..82] != h2[..4] {
        return Err("Base58Check checksum mismatch");
    }
    let version: [u8; 4] = raw[0..4].try_into().unwrap();
    // SLIP-132 public version prefixes accepted by `aegis-check` (`xpub`, `ypub`, `zpub`, `tpub`, `upub`, `vpub`).
    let network = match version {
        [0x04, 0x88, 0xB2, 0x1E] | [0x04, 0x9D, 0x7C, 0xB2] | [0x04, 0xB2, 0x47, 0x46] => {
            CoinNetwork::Mainnet
        }
        [0x04, 0x35, 0x87, 0xCF] | [0x04, 0x4A, 0x52, 0x62] | [0x04, 0x5F, 0x1C, 0xF6] => {
            CoinNetwork::Testnet
        }
        _ => return Err("unknown or private extended-key version"),
    };
    let key: [u8; 33] = raw[45..78].try_into().unwrap();
    if k256::PublicKey::from_sec1_bytes(&key).is_err() {
        return Err("invalid secp256k1 public key");
    }
    Ok((
        CheckedXpub {
            version,
            depth: raw[4],
            parent_fingerprint: raw[5..9].try_into().unwrap(),
            child_number: u32::from_be_bytes(raw[9..13].try_into().unwrap()),
            chain_code: raw[13..45].try_into().unwrap(),
            key,
        },
        network,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TextTail {
    Bare,
    Multipath,
    Receive,
    Change,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedTextAccount {
    script: AccountScript,
    network: CoinNetwork,
    master_fingerprint: [u8; 4],
    account_path: Vec<u32>,
    xpub: CheckedXpub,
}

/// Later checks that `aegis-jni` (`account_frame` -> `read_backup_text` /
/// `parse_descriptor`) and `aegis-cli` (`parse_descriptor`) apply to UTF-8 text
/// returned by [`BbqrDecoder::for_text`].
fn parse_one_text_line(line: &str) -> Result<(ParsedTextAccount, TextTail), &'static str> {
    if line.contains(['\n', '\r']) {
        return Err("newline inside single line");
    }
    let body = match line.rsplit_once('#') {
        Some((b, sum)) => {
            if sum.len() != 8
                || bip380_descriptor_checksum(b).as_ref().map(|c| &c[..]) != Some(sum.as_bytes())
            {
                return Err("BIP 380 checksum mismatch");
            }
            b
        }
        None => line,
    };
    let (script, inner, close) = if let Some(s) = bare_key_script(body) {
        (s, body, "")
    } else if let Some(r) = body.strip_prefix("wpkh(") {
        (AccountScript::P2wpkh, r, ")")
    } else if let Some(r) = body.strip_prefix("tr(") {
        (AccountScript::P2tr, r, ")")
    } else if let Some(r) = body.strip_prefix("sh(wpkh(") {
        (AccountScript::P2shP2wpkh, r, ")")
    } else if let Some(r) = body.strip_prefix("pkh(") {
        (AccountScript::P2pkh, r, ")")
    } else {
        return Err("unsupported descriptor wrapper");
    };
    let inner = inner.strip_suffix(close).ok_or("missing closing paren")?;
    let inner = inner.strip_prefix('[').ok_or("missing '[' origin")?;
    let (origin, key) = inner.split_once(']').ok_or("unclosed ']' origin")?;
    let (key, tail) = if let Some(k) = key.strip_suffix("/<0;1>/*") {
        (k, TextTail::Multipath)
    } else if let Some(k) = key.strip_suffix("/0/*") {
        (k, TextTail::Receive)
    } else if let Some(k) = key.strip_suffix("/1/*") {
        (k, TextTail::Change)
    } else if key.contains('/') {
        return Err("unsupported derivation tail");
    } else {
        (key, TextTail::Bare)
    };

    let mut parts = origin.split('/');
    let fp_hex = parts.next().ok_or("missing fingerprint")?;
    if fp_hex.len() != 8 {
        return Err("fingerprint length");
    }
    let fp_vec = hex_decode(fp_hex).map_err(|_| "bad fingerprint hex")?;
    let master_fingerprint: [u8; 4] = fp_vec.try_into().unwrap();
    if master_fingerprint == [0, 0, 0, 0] {
        return Err("zero master fingerprint");
    }

    let mut account_path = Vec::new();
    for p in parts {
        let num = p
            .strip_suffix('\'')
            .or_else(|| p.strip_suffix('h'))
            .ok_or("unhardened step")?;
        if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
            return Err("bad step digits");
        }
        let n: u32 = num.parse().map_err(|_| "step overflow")?;
        if n >= HARDENED {
            return Err("step >= 2^31");
        }
        account_path.push(n | HARDENED);
    }

    let (xpub, network) = parse_checked_xpub(key)?;
    // SLIP-132 script-specific prefixes (`zpub`/`vpub` = P2WPKH, `ypub`/`upub` = P2SH-P2WPKH)
    // must match the outer script wrapper (`aegis-check` / `bare_key_script`).
    let version_agrees = match xpub.version {
        [0x04, 0x88, 0xB2, 0x1E] | [0x04, 0x35, 0x87, 0xCF] => true,
        [0x04, 0xB2, 0x47, 0x46] | [0x04, 0x5F, 0x1C, 0xF6] => script == AccountScript::P2wpkh,
        [0x04, 0x9D, 0x7C, 0xB2] | [0x04, 0x4A, 0x52, 0x62] => script == AccountScript::P2shP2wpkh,
        _ => false,
    };
    if !version_agrees {
        return Err("SLIP-132 version mismatches script");
    }

    // §4.1 enrollment checks (`aegis-jni::parse_descriptor`): 3-step `purpose'/coin'/account'`,
    // matching `xpub.depth`, `xpub.child_number`, and `network`.
    let expected_purpose = match script {
        AccountScript::P2pkh => 44,
        AccountScript::P2shP2wpkh => 49,
        AccountScript::P2wpkh => 84,
        AccountScript::P2tr => 86,
    };
    let expected_coin = match network {
        CoinNetwork::Mainnet => 0,
        CoinNetwork::Testnet => 1,
    };
    if account_path.len() != 3
        || account_path[0] != (expected_purpose | HARDENED)
        || account_path[1] != (expected_coin | HARDENED)
    {
        return Err("non-canonical account path for script/network");
    }
    if xpub.depth != 3 || xpub.child_number != account_path[2] {
        return Err("xpub depth or child_number mismatches path");
    }

    Ok((
        ParsedTextAccount {
            script,
            network,
            master_fingerprint,
            account_path,
            xpub,
        },
        tail,
    ))
}

fn check_later_text_account(bytes: &[u8]) -> Result<ParsedTextAccount, &'static str> {
    let text = core::str::from_utf8(bytes).map_err(|_| "not UTF-8")?;
    let stripped = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let two = stripped
        .split_once('\n')
        .filter(|_| text.trim().contains('\n'));
    if let Some((first, second)) = two {
        let first = first.strip_suffix('\r').unwrap_or(first);
        let (a, ta) = parse_one_text_line(first)?;
        let (b, tb) = parse_one_text_line(second)?;
        if !matches!(
            (ta, tb),
            (TextTail::Receive, TextTail::Change) | (TextTail::Change, TextTail::Receive)
        ) {
            return Err("two-line export must pair /0/* and /1/*");
        }
        if a != b {
            return Err("receive and change lines disagree");
        }
        Ok(a)
    } else {
        let (a, tail) = parse_one_text_line(text.trim())?;
        if tail == TextTail::Change {
            return Err("change-only descriptor");
        }
        Ok(a)
    }
}

// ============================================================================
// 1 & 2. Checksummed BC-UR forms (`decode_single_account` and `AccountScanner`)
// ============================================================================

#[test]
fn decode_single_account_damaged_copies_never_yield_another_account() {
    let bytewords_alpha = b"abcdefghijklmnopqrstuvwxyz";
    let bcr_bundle = expected_bcr_bundle_account();
    let bcr_bip84 = expected_single_account(BCR_MASTER_FP, AccountScript::P2wpkh, 84, BCR_XPUB_84);

    let hdkey_84 = build_hdkey_map(
        BCR_BIP84_PUB_HEX,
        BCR_BIP84_CC_HEX,
        84,
        0,
        0,
        BCR_MASTER_FP,
        BCR_BIP84_PFP,
        304,
        false,
    );
    let hdkey_84_v2 = build_hdkey_map(
        BCR_BIP84_PUB_HEX,
        BCR_BIP84_CC_HEX,
        84,
        0,
        0,
        BCR_MASTER_FP,
        BCR_BIP84_PFP,
        40304,
        false,
    );
    let co_84_ur = ur::encode_single(
        "crypto-output",
        &build_v1_crypto_output_cbor(404, &hdkey_84),
    );
    let od_84_csum_ur = ur::encode_single(
        "output-descriptor",
        &build_v2_output_descriptor_cbor("wpkh(@0/<0;1>/*)#tjn2smvh", &hdkey_84_v2),
    );
    let od_84_plain_ur = ur::encode_single(
        "output-descriptor",
        &build_v2_output_descriptor_cbor("wpkh(@0/<0;1>/*)", &hdkey_84_v2),
    );
    let crypto_hdkey_84_ur = ur::encode_single("crypto-hdkey", &hdkey_84);
    let hdkey_84_ur = ur::encode_single("hdkey", &hdkey_84);

    // Single-fragment multipart form `ur:hdkey/1-1/<part>` (also accepted by `decode_single_account`).
    let part_1_of_1 = aegis_qr::fountain::Part {
        seq_num: 1,
        seq_len: 1,
        message_len: hdkey_84.len(),
        checksum: aegis_qr::crc32::crc32(&hdkey_84),
        data: hdkey_84.clone(),
    };
    let hdkey_1_of_1_ur = format!(
        "ur:hdkey/1-1/{}",
        aegis_qr::bytewords::encode_minimal(&part_1_of_1.to_cbor())
    );

    let forms: &[(&str, &str, &EnrolledAccount)] = &[
        (
            "ur:crypto-account (single)",
            BCR_2020_015_CRYPTO_ACCOUNT_UR,
            &bcr_bundle,
        ),
        (
            "ur:account-descriptor (single)",
            BCR_2023_019_ACCOUNT_DESCRIPTOR_UR,
            &bcr_bundle,
        ),
        ("ur:crypto-output (single)", &co_84_ur, &bcr_bip84),
        (
            "ur:output-descriptor#checksum (single)",
            &od_84_csum_ur,
            &bcr_bip84,
        ),
        (
            "ur:output-descriptor unchecksummed-inner (single)",
            &od_84_plain_ur,
            &bcr_bip84,
        ),
        ("ur:crypto-hdkey (single)", &crypto_hdkey_84_ur, &bcr_bip84),
        ("ur:hdkey (single)", &hdkey_84_ur, &bcr_bip84),
        (
            "ur:hdkey/1-1 (single-fragment)",
            &hdkey_1_of_1_ur,
            &bcr_bip84,
        ),
    ];

    for &(name, valid_ur, expected) in forms {
        // Sanity check: the undamaged vector decodes to the independently specified account.
        assert_eq!(
            &decode_single_account(valid_ur).expect("valid starting vector"),
            expected,
            "{name}"
        );

        let mut counts = Counts::default();
        let damages = single_string_damages(valid_ur, bytewords_alpha, name.as_bytes());
        for bad in &damages {
            match decode_single_account(bad) {
                Ok(got) => {
                    assert_eq!(
                        &got, expected,
                        "{name}: damaged single-frame UR produced a DIFFERENT account!\nchanged frame: {bad}\nexpected: {expected:?}\ngot: {got:?}"
                    );
                    counts.record_unchanged();
                }
                Err(_) => counts.record_refused(),
            }
        }

        // Case-insensitive UR letters and identical-char neighbour swaps remain `unchanged`;
        // every actual corruption is `refused`; zero are `unfinished` or `passed_unseen`.
        assert_eq!(counts.tried, damages.len());
        assert_eq!(counts.unfinished, 0);
        assert_eq!(counts.passed_unseen, 0);
        assert!(counts.refused > 1_000, "{name}: {counts:?}");
        assert!(counts.unchanged > 0, "{name}: {counts:?}");
        println!(
            "[decode_single_account] {name}: tried={}, refused={}, unfinished={}, unchanged={}",
            counts.tried, counts.refused, counts.unfinished, counts.unchanged
        );
    }
}

#[test]
fn account_scanner_single_and_multipart_damaged_copies_never_yield_another_account() {
    let bytewords_alpha = b"abcdefghijklmnopqrstuvwxyz";
    let bcr_bundle = expected_bcr_bundle_account();
    let bcr_bip84 = expected_single_account(BCR_MASTER_FP, AccountScript::P2wpkh, 84, BCR_XPUB_84);
    let bip84_spec_expected = expected_single_account(
        BIP84_SPEC_MASTER_FP,
        AccountScript::P2wpkh,
        84,
        BIP84_SPEC_XPUB,
    );

    // Primary CBOR payloads from BCR-2020-015 / BCR-2023-019 (`37b5eed4`).
    let cbor_crypto_account_a = ur::decode_single(BCR_2020_015_CRYPTO_ACCOUNT_UR)
        .unwrap()
        .cbor;
    let cbor_account_desc_a = ur::decode_single(BCR_2023_019_ACCOUNT_DESCRIPTOR_UR)
        .unwrap()
        .cbor;
    let hdkey_84_v1 = build_hdkey_map(
        BCR_BIP84_PUB_HEX,
        BCR_BIP84_CC_HEX,
        84,
        0,
        0,
        BCR_MASTER_FP,
        BCR_BIP84_PFP,
        304,
        false,
    );
    let hdkey_84_v2 = build_hdkey_map(
        BCR_BIP84_PUB_HEX,
        BCR_BIP84_CC_HEX,
        84,
        0,
        0,
        BCR_MASTER_FP,
        BCR_BIP84_PFP,
        40304,
        false,
    );
    let co_84_a = build_v1_crypto_output_cbor(404, &hdkey_84_v1);
    let od_84_a = build_v2_output_descriptor_cbor("wpkh(@0/<0;1>/*)#tjn2smvh", &hdkey_84_v2);

    // Second distinct exports for cross-export mixing:
    // - BIP 84 official spec vector (`73c5da0a`) for `crypto-account` and `account-descriptor`,
    // - BCR-2020-015 BIP 86 (`37b5eed4/86'/0'/0'`) for `crypto-output`, `output-descriptor`,
    //   `crypto-hdkey` and `hdkey` (exact same CBOR byte length on `crypto-output` and `hdkey`
    //   so `seq_len`, `message_len` and `fragment_len` coincide and only CRC-32 differs!).
    let hdkey_bip84_spec_v1 = build_hdkey_map(
        BIP84_SPEC_PUB_HEX,
        BIP84_SPEC_CC_HEX,
        84,
        0,
        0,
        BIP84_SPEC_MASTER_FP,
        BIP84_SPEC_PFP,
        304,
        false,
    );
    let hdkey_bip84_spec_v2 = build_hdkey_map(
        BIP84_SPEC_PUB_HEX,
        BIP84_SPEC_CC_HEX,
        84,
        0,
        0,
        BIP84_SPEC_MASTER_FP,
        BIP84_SPEC_PFP,
        40304,
        false,
    );
    let cbor_crypto_account_b = build_v1_crypto_account_cbor(
        BIP84_SPEC_MASTER_FP,
        &build_v1_crypto_output_cbor(404, &hdkey_bip84_spec_v1),
    );
    let cbor_account_desc_b = build_v2_account_descriptor_cbor(
        BIP84_SPEC_MASTER_FP,
        &build_v2_output_descriptor_cbor("wpkh(@0)#zwxyzmuc", &hdkey_bip84_spec_v2),
    );
    assert_eq!(
        decode_single_account(&ur::encode_single("crypto-account", &cbor_crypto_account_b))
            .unwrap(),
        bip84_spec_expected
    );

    let hdkey_86_v1 = build_hdkey_map(
        BCR_BIP86_PUB_HEX,
        BCR_BIP86_CC_HEX,
        86,
        0,
        0,
        BCR_MASTER_FP,
        BCR_BIP86_PFP,
        304,
        false,
    );
    let hdkey_86_v2 = build_hdkey_map(
        BCR_BIP86_PUB_HEX,
        BCR_BIP86_CC_HEX,
        86,
        0,
        0,
        BCR_MASTER_FP,
        BCR_BIP86_PFP,
        40304,
        false,
    );
    assert_eq!(
        hdkey_84_v1.len(),
        hdkey_86_v1.len(),
        "equal-length CBOR exercises fountain CRC mismatch when seq_len and message_len match"
    );
    let co_86_b = build_v1_crypto_output_cbor(409, &hdkey_86_v1);
    assert_eq!(co_84_a.len(), co_86_b.len());
    let od_86_b = build_v2_output_descriptor_cbor("tr(@0/<0;1>/*)#n3cue0ad", &hdkey_86_v2);

    // 1. Single-frame `AccountScanner` across all 6 UR types.
    let single_cases: &[(&str, String, &EnrolledAccount)] = &[
        (
            "AccountScanner single ur:crypto-account",
            BCR_2020_015_CRYPTO_ACCOUNT_UR.to_string(),
            &bcr_bundle,
        ),
        (
            "AccountScanner single ur:account-descriptor",
            BCR_2023_019_ACCOUNT_DESCRIPTOR_UR.to_string(),
            &bcr_bundle,
        ),
        (
            "AccountScanner single ur:crypto-output",
            ur::encode_single("crypto-output", &co_84_a),
            &bcr_bip84,
        ),
        (
            "AccountScanner single ur:output-descriptor",
            ur::encode_single("output-descriptor", &od_84_a),
            &bcr_bip84,
        ),
        (
            "AccountScanner single ur:crypto-hdkey",
            ur::encode_single("crypto-hdkey", &hdkey_84_v1),
            &bcr_bip84,
        ),
        (
            "AccountScanner single ur:hdkey",
            ur::encode_single("hdkey", &hdkey_84_v1),
            &bcr_bip84,
        ),
    ];

    for (name, frame, expected) in single_cases {
        let mut counts = Counts::default();
        for bad in single_string_damages(frame, bytewords_alpha, name.as_bytes()) {
            check_account_scanner_sequence(&[bad], expected, &mut counts, name);
        }
        assert!(counts.refused > 1_000, "{name}: {counts:?}");
        assert!(counts.unchanged > 0, "{name}: {counts:?}");
        println!(
            "[AccountScanner single] {name}: tried={}, refused={}, unfinished={}, unchanged={}",
            counts.tried, counts.refused, counts.unfinished, counts.unchanged
        );
    }

    // 2. Multipart fountain `AccountScanner` across all 6 UR types.
    struct MultiCase<'a> {
        name: &'a str,
        ur_type_a: &'a str,
        cbor_a: &'a [u8],
        max_frag_a: usize,
        ur_type_b: &'a str,
        cbor_b: &'a [u8],
        max_frag_b: usize,
        expected: &'a EnrolledAccount,
    }

    let multi_cases = [
        MultiCase {
            name: "AccountScanner multipart ur:crypto-account",
            ur_type_a: "crypto-account",
            cbor_a: &cbor_crypto_account_a,
            max_frag_a: 180,
            ur_type_b: "crypto-account",
            cbor_b: &cbor_crypto_account_b,
            max_frag_b: 40,
            expected: &bcr_bundle,
        },
        MultiCase {
            name: "AccountScanner multipart ur:account-descriptor",
            ur_type_a: "account-descriptor",
            cbor_a: &cbor_account_desc_a,
            max_frag_a: 190,
            ur_type_b: "account-descriptor",
            cbor_b: &cbor_account_desc_b,
            max_frag_b: 45,
            expected: &bcr_bundle,
        },
        MultiCase {
            name: "AccountScanner multipart ur:crypto-output",
            ur_type_a: "crypto-output",
            cbor_a: &co_84_a,
            max_frag_a: 30,
            ur_type_b: "crypto-output",
            cbor_b: &co_86_b,
            max_frag_b: 30,
            expected: &bcr_bip84,
        },
        MultiCase {
            name: "AccountScanner multipart ur:output-descriptor",
            ur_type_a: "output-descriptor",
            cbor_a: &od_84_a,
            max_frag_a: 35,
            ur_type_b: "output-descriptor",
            cbor_b: &od_86_b,
            max_frag_b: 35,
            expected: &bcr_bip84,
        },
        MultiCase {
            name: "AccountScanner multipart ur:crypto-hdkey",
            ur_type_a: "crypto-hdkey",
            cbor_a: &hdkey_84_v1,
            max_frag_a: 30,
            ur_type_b: "crypto-hdkey",
            cbor_b: &hdkey_86_v1,
            max_frag_b: 30,
            expected: &bcr_bip84,
        },
        MultiCase {
            name: "AccountScanner multipart ur:hdkey (mixed with crypto-hdkey)",
            ur_type_a: "hdkey",
            cbor_a: &hdkey_84_v1,
            max_frag_a: 30,
            ur_type_b: "crypto-hdkey",
            cbor_b: &hdkey_86_v1,
            max_frag_b: 30,
            expected: &bcr_bip84,
        },
    ];

    for mc in &multi_cases {
        let mut enc_a = UrEncoder::new(mc.ur_type_a, mc.cbor_a, mc.max_frag_a).unwrap();
        assert!(!enc_a.is_single_part(), "{} A must be multipart", mc.name);
        let seq_len_a = enc_a.seq_len();
        let frames_a: Vec<String> = (0..seq_len_a).map(|_| enc_a.next_part()).collect();

        let mut enc_b = UrEncoder::new(mc.ur_type_b, mc.cbor_b, mc.max_frag_b).unwrap();
        assert!(!enc_b.is_single_part(), "{} B must be multipart", mc.name);
        let frames_b: Vec<String> = (0..enc_b.seq_len()).map(|_| enc_b.next_part()).collect();

        let mut counts = Counts::default();
        for seq in multi_frame_damages(&frames_a, &frames_b, bytewords_alpha, mc.name.as_bytes()) {
            check_account_scanner_sequence(&seq, mc.expected, &mut counts, mc.name);
        }

        // Also test injecting a complete single-frame second export mid-scan after frame 0 of A:
        // `UrDecoder` refuses a single-part frame mid-multipart with `UrError::Mismatch`.
        let single_b = ur::encode_single(mc.ur_type_b, mc.cbor_b);
        let mut mid_single_b = vec![frames_a[0].clone(), single_b];
        mid_single_b.extend_from_slice(&frames_a[1..]);
        check_account_scanner_sequence(&mid_single_b, mc.expected, &mut counts, mc.name);

        // Also test dropping frames from an over-provisioned fountain stream (`seq_len + 4` parts,
        // including mixed XOR fountain parts) so dropped frames exercise fountain recovery to the
        // exact original account as well as `Incomplete`.
        let mut enc_extra = UrEncoder::new(mc.ur_type_a, mc.cbor_a, mc.max_frag_a).unwrap();
        let rich_frames: Vec<String> = (0..(seq_len_a + 4))
            .map(|_| enc_extra.next_part_qr())
            .collect();
        for drop_idx in 0..rich_frames.len() {
            let mut seq = rich_frames.clone();
            seq.remove(drop_idx);
            check_account_scanner_sequence(&seq, mc.expected, &mut counts, mc.name);
        }

        assert!(counts.refused > 2_000, "{}: {counts:?}", mc.name);
        assert!(counts.unfinished > 0, "{}: {counts:?}", mc.name);
        assert!(counts.unchanged > 0, "{}: {counts:?}", mc.name);
        println!(
            "[AccountScanner multipart] {}: tried={}, refused={}, unfinished={}, unchanged={}",
            mc.name, counts.tried, counts.refused, counts.unfinished, counts.unchanged
        );
    }
}

// ============================================================================
// 3. Recovery: damaged copy followed by correct frames (with documented resets)
// ============================================================================

#[test]
fn damaged_copy_followed_by_correct_frames_recovers_original_account() {
    let bcr_bundle = expected_bcr_bundle_account();
    let bcr_bip84 = expected_single_account(BCR_MASTER_FP, AccountScript::P2wpkh, 84, BCR_XPUB_84);
    let bcr_bip86 = expected_single_account(BCR_MASTER_FP, AccountScript::P2tr, 86, BCR_XPUB_86);

    let hdkey_84 = build_hdkey_map(
        BCR_BIP84_PUB_HEX,
        BCR_BIP84_CC_HEX,
        84,
        0,
        0,
        BCR_MASTER_FP,
        BCR_BIP84_PFP,
        304,
        false,
    );
    let hdkey_84_v2 = build_hdkey_map(
        BCR_BIP84_PUB_HEX,
        BCR_BIP84_CC_HEX,
        84,
        0,
        0,
        BCR_MASTER_FP,
        BCR_BIP84_PFP,
        40304,
        false,
    );
    let hdkey_86 = build_hdkey_map(
        BCR_BIP86_PUB_HEX,
        BCR_BIP86_CC_HEX,
        86,
        0,
        0,
        BCR_MASTER_FP,
        BCR_BIP86_PFP,
        304,
        false,
    );
    let co_84 = build_v1_crypto_output_cbor(404, &hdkey_84);
    let od_84 = build_v2_output_descriptor_cbor("wpkh(@0/<0;1>/*)#tjn2smvh", &hdkey_84_v2);

    // Sanity-check the foreign multipart export (`hdkey_86`) once up front.
    let mut foreign_enc = UrEncoder::new("crypto-hdkey", &hdkey_86, 30).unwrap();
    let foreign_parts: Vec<String> = (0..foreign_enc.seq_len())
        .map(|_| foreign_enc.next_part())
        .collect();
    let mut s_foreign = AccountScanner::new();
    let mut got_foreign = None;
    for f in &foreign_parts {
        if let AccountProgress::Complete(acc) = s_foreign.receive(f).unwrap() {
            got_foreign = Some(acc);
            break;
        }
    }
    assert_eq!(got_foreign.as_ref(), Some(&bcr_bip86));
    let foreign_part1 = &foreign_parts[0];

    // A. `AccountScanner`: every UR account type recovers after:
    //    (1) a refused damaged first frame (no reset required per README.md §Strictness),
    //    (2) a refused damaged frame mid-series (no reset required; progress is kept),
    //    (3) a completed-but-refused series (bad fountain CRC-32 or private-key CBOR;
    //        auto-dropped per README.md §Strictness, so no reset is required), and
    //    (4) an unfinished partial frame from a different export (reset required via
    //        `AccountScanner::reset()` to clear partial multipart state).
    let ur_forms: &[(&str, Vec<u8>, &EnrolledAccount)] = &[
        (
            "crypto-account",
            ur::decode_single(BCR_2020_015_CRYPTO_ACCOUNT_UR)
                .unwrap()
                .cbor,
            &bcr_bundle,
        ),
        (
            "account-descriptor",
            ur::decode_single(BCR_2023_019_ACCOUNT_DESCRIPTOR_UR)
                .unwrap()
                .cbor,
            &bcr_bundle,
        ),
        ("crypto-output", co_84, &bcr_bip84),
        ("output-descriptor", od_84, &bcr_bip84),
        ("crypto-hdkey", hdkey_84.clone(), &bcr_bip84),
        ("hdkey", hdkey_84, &bcr_bip84),
    ];

    for (ur_type, cbor, expected) in ur_forms {
        let single_good = ur::encode_single(ur_type, cbor);
        let mut bad_single = single_good.clone();
        let last = bad_single.pop().unwrap();
        bad_single.push(if last == 'a' { 'e' } else { 'a' });

        // (1) Refused damaged single frame & refused PSBT UR -> single good frame (no reset).
        let mut s = AccountScanner::new();
        assert!(s.receive(&bad_single).is_err());
        assert_eq!(
            s.receive("ur:crypto-psbt/aeaeaeae"),
            Err(AccountError::UnsupportedUrType)
        );
        assert_eq!(
            s.receive(BCR_2020_007_MASTER_XPRV_UR),
            Err(AccountError::PrivateKey)
        );
        assert_eq!(
            s.receive(&single_good),
            Ok(AccountProgress::Complete((*expected).clone()))
        );

        // (2) Multipart scan: valid part 1 -> damaged part (corrupted bytewords, cut-off frame,
        //     and foreign export part) -> remaining valid parts (no reset; progress kept).
        let max_frag = if cbor.len() > 200 { 150 } else { 30 };
        let mut enc = UrEncoder::new(ur_type, cbor, max_frag).unwrap();
        let good_parts: Vec<String> = (0..enc.seq_len()).map(|_| enc.next_part()).collect();
        assert!(good_parts.len() >= 2);

        let mut s_mid = AccountScanner::new();
        assert!(matches!(
            s_mid.receive(&good_parts[0]),
            Ok(AccountProgress::Incomplete { received: 1, .. })
        ));
        let mut corrupted_p2 = good_parts[1].clone();
        let tail = corrupted_p2.pop().unwrap();
        corrupted_p2.push(if tail == 'a' { 'e' } else { 'a' });
        assert!(s_mid.receive(&corrupted_p2).is_err());
        assert!(s_mid
            .receive(&good_parts[1][..good_parts[1].len() / 2])
            .is_err());
        assert!(s_mid.receive(foreign_part1).is_err());

        let mut finished = None;
        for f in &good_parts[1..] {
            if let AccountProgress::Complete(acc) = s_mid.receive(f).unwrap() {
                finished = Some(acc);
                break;
            }
        }
        assert_eq!(finished.as_ref(), Some(*expected), "mid-scan {ur_type}");

        // (3) Completed-but-refused multipart UR series (corrupted whole-message fountain
        //     checksum across all parts) drops itself automatically without `reset()`.
        let mut bad_fountain = aegis_qr::fountain::FountainEncoder::new(cbor, max_frag, 10, 0);
        let mut s_drop = AccountScanner::new();
        let mut saw_checksum_err = false;
        for _ in 0..bad_fountain.seq_len() {
            let mut p = bad_fountain.next_part();
            p.checksum ^= 1;
            let frame = format!(
                "ur:{ur_type}/{}-{}/{}",
                p.seq_num,
                p.seq_len,
                aegis_qr::bytewords::encode_minimal(&p.to_cbor())
            );
            if s_drop.receive(&frame).is_err() {
                saw_checksum_err = true;
            }
        }
        assert!(saw_checksum_err);
        let mut recovered = None;
        for f in &good_parts {
            if let AccountProgress::Complete(acc) = s_drop.receive(f).unwrap() {
                recovered = Some(acc);
                break;
            }
        }
        assert_eq!(recovered.as_ref(), Some(*expected), "post-crc {ur_type}");

        // (4) Unfinished partial scan from a different account export (`foreign_part1`),
        //     followed by `AccountScanner::reset()` (as documented), then `good_parts`.
        let mut s_reset = AccountScanner::new();
        assert!(matches!(
            s_reset.receive(foreign_part1),
            Ok(AccountProgress::Incomplete { received: 1, .. })
        ));
        s_reset.reset();
        let mut after_reset = None;
        for f in &good_parts {
            if let AccountProgress::Complete(acc) = s_reset.receive(f).unwrap() {
                after_reset = Some(acc);
                break;
            }
        }
        assert_eq!(after_reset.as_ref(), Some(*expected), "reset {ur_type}");
    }

    // B. `BbqrDecoder::for_text()`: `HU`, `2U` and `ZU` recover after:
    //    (1) refused damaged frames before or mid-series (no reset required),
    //    (2) a completed `ZU` series that fails raw-deflate inflation (auto-resets per `bbqr.rs`),
    //    (3) an accepted damaged/foreign frame or `BbqrError::Mismatch` (reset required per
    //        README.md line 44 and `bbqr.rs` lines 192-196 by starting a fresh
    //        `BbqrDecoder::for_text()`).
    type BbqrCase<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a [u8]);
    let bbqr_series: &[BbqrCase<'_>] = &[
        (
            "BBQr HU",
            WPKH_TWO_H_3,
            BIP84_TWO_H_3,
            WPKH_TWO_LINE.as_bytes(),
        ),
        (
            "BBQr 2U",
            WPKH_COMBINED_2_3,
            BIP84_COMBINED_2_3,
            WPKH_COMBINED.as_bytes(),
        ),
        (
            "BBQr ZU",
            WPKH_TWO_Z_3,
            BIP84_TWO_Z_3,
            WPKH_TWO_LINE.as_bytes(),
        ),
    ];

    for &(label, good, foreign, expected_bytes) in bbqr_series {
        // (1) Refused first frame and refused mid-series frames keep progress without reset.
        let mut d = BbqrDecoder::for_text();
        assert!(d.receive("B$HP010070736274FF").is_err());
        assert!(d.receive(&good[0][..7]).is_err());
        d.receive(good[0]).unwrap();
        assert_eq!(d.progress(), Some((1, 3)));
        assert!(d.receive("B$HU0301abc").is_err());
        d.receive(good[1]).unwrap();
        d.receive(good[2]).unwrap();
        assert_eq!(
            d.result(),
            Some(&(FileType::Text, expected_bytes.to_vec())),
            "{label} mid-series"
        );

        // (2) Completed invalid raw-deflate `ZU` series resets itself automatically.
        let mut d_inflate = BbqrDecoder::for_text();
        assert_eq!(d_inflate.receive("B$ZU0100777Q"), Err(BbqrError::Inflate));
        for &f in good {
            d_inflate.receive(f).unwrap();
        }
        assert_eq!(
            d_inflate.result(),
            Some(&(FileType::Text, expected_bytes.to_vec())),
            "{label} post-inflate"
        );

        // (3) Foreign frame 0 (`BbqrError::Mismatch` on conflicting duplicate frame 0):
        //     README.md line 44 documents resetting (`BbqrDecoder::for_text()`) before rescanning.
        let mut d_foreign = BbqrDecoder::for_text();
        d_foreign.receive(good[0]).unwrap();
        assert_eq!(
            d_foreign.receive(foreign[0]),
            Err(BbqrError::Mismatch),
            "{label} conflicting duplicate index 0"
        );
        d_foreign = BbqrDecoder::for_text();
        for &f in good {
            d_foreign.receive(f).unwrap();
        }
        assert_eq!(
            d_foreign.result(),
            Some(&(FileType::Text, expected_bytes.to_vec())),
            "{label} after reset"
        );
    }
}

// ============================================================================
// 4. Dedicated tests for forms without a checksum of their own
// ============================================================================

fn expected_coldcard_parsed_account() -> ParsedTextAccount {
    let (xpub, network) = parse_checked_xpub(CC_XPUB_84).unwrap();
    ParsedTextAccount {
        script: AccountScript::P2wpkh,
        network,
        master_fingerprint: CC_MASTER_FP,
        account_path: vec![84 | HARDENED, HARDENED, HARDENED],
        xpub,
    }
}

/// Form without a checksum of its own #1: **BBQr `HU` (`Encoding::Hex` + `FileType::Text`)**
/// read by [`BbqrDecoder::for_text`].
///
/// - **Why it has no checksum:** Coinkite's BBQr header (`B$HU<total><index>`) has no
///   per-frame checksum, whole-file checksum, or series identifier (`README.md` §Strictness),
///   and upper-case hex carries no redundancy beyond even length and `[0-9A-F]`.
/// - **What gets through `BbqrDecoder::for_text`:**
///   1. Any substitution of a payload hex digit (`i >= 8`) by another `[0-9A-F]` digit;
///   2. Any swap of two adjacent differing payload hex digits;
///   3. Any even-length trailing truncation that leaves at least 1 payload byte (`>= 2` hex chars);
///   4. Any cross-export splice of frames sharing `B$HU<total>` and non-final frame length.
/// - **Which later check catches it:** When the text inside is a BIP 380 checksummed descriptor
///   (Coldcard's standard export), UTF-8 decoding + [`bip380_descriptor_checksum`] + BIP 32
///   Base58Check (`xpub`) + two-line `/0/*` == `/1/*` account equality reject every altered
///   payload, except cutting off *only* the optional 9-byte `#<8-char-checksum>` trailer on
///   `WPKH_COMBINED_H_1` or on line 2 of `WPKH_TWO_H_3` (2 cases total), both of which yield
///   **exactly the original account**.
#[test]
fn unchecksummed_form_bbqr_hu_hex_text_records_unseen_edits_and_later_checks() {
    let hex_alpha = b"0123456789ABCDEF";
    let orig_single = WPKH_COMBINED.as_bytes();
    let orig_two = WPKH_TWO_LINE.as_bytes();
    let expected_cc = expected_coldcard_parsed_account();
    assert_eq!(check_later_text_account(orig_single).unwrap(), expected_cc);
    assert_eq!(check_later_text_account(orig_two).unwrap(), expected_cc);

    let mut raw_counts = Counts::default();
    let mut later_refused = 0usize;
    let mut later_unchanged_after_csum_strip = 0usize;

    // 1. Single-frame `WPKH_COMBINED_H_1`: try ALL 15 other hex digits at every payload byte
    //    `8..len` (in full), plus all 4-replacement header edits, all 1-char drops, all
    //    neighbour swaps, and all prefix cuts.
    let f0 = WPKH_COMBINED_H_1[0];
    let mut single_damages = single_string_damages(f0, hex_alpha, b"bbqr-hu-1");
    for pos in 8..f0.len() {
        for &h in hex_alpha {
            if h != f0.as_bytes()[pos] {
                let mut s = String::with_capacity(f0.len());
                s.push_str(&f0[..pos]);
                s.push(h as char);
                s.push_str(&f0[pos + 1..]);
                single_damages.push(s);
            }
        }
    }

    for bad in &single_damages {
        let mut d = BbqrDecoder::for_text();
        match d.receive(bad) {
            Err(_) => raw_counts.record_refused(),
            Ok(()) => match d.result() {
                None => raw_counts.record_unfinished(),
                Some((_, bytes)) if bytes.as_slice() == orig_single => {
                    raw_counts.record_unchanged();
                }
                Some((_, bytes)) => {
                    raw_counts.record_passed_unseen();
                    match check_later_text_account(bytes) {
                        Err(_) => later_refused += 1,
                        Ok(acc) => {
                            assert_eq!(
                                acc, expected_cc,
                                "BBQr HU single: altered payload gave a DIFFERENT account!\nframe: {bad}\ngot: {acc:?}"
                            );
                            later_unchanged_after_csum_strip += 1;
                        }
                    }
                }
            },
        }
    }

    // 2. Multi-frame 3-part `WPKH_TWO_H_3` mixed with 3-part `BIP84_TWO_H_3`.
    let frames_a: Vec<String> = WPKH_TWO_H_3.iter().map(|s| (*s).to_string()).collect();
    let frames_b: Vec<String> = BIP84_TWO_H_3.iter().map(|s| (*s).to_string()).collect();
    for seq in multi_frame_damages(&frames_a, &frames_b, hex_alpha, b"bbqr-hu-3") {
        let mut d = BbqrDecoder::for_text();
        let mut err = false;
        for f in &seq {
            if d.receive(f).is_err() {
                err = true;
                break;
            }
        }
        if err {
            raw_counts.record_refused();
        } else if let Some((_, bytes)) = d.result() {
            if bytes.as_slice() == orig_two {
                raw_counts.record_unchanged();
            } else {
                raw_counts.record_passed_unseen();
                match check_later_text_account(bytes) {
                    Err(_) => later_refused += 1,
                    Ok(acc) => {
                        assert_eq!(
                            acc, expected_cc,
                            "BBQr HU multi: altered sequence gave a DIFFERENT account!\nseq: {seq:?}\ngot: {acc:?}"
                        );
                        later_unchanged_after_csum_strip += 1;
                    }
                }
            }
        } else {
            raw_counts.record_unfinished();
        }
    }

    assert!(raw_counts.passed_unseen > 5_000, "{raw_counts:?}");
    // Cutting the 9-byte `#l07d6h6y` trailer off `WPKH_COMBINED_H_1` or the 9-byte
    // `#nt2p6qne` trailer off line 2 of `WPKH_TWO_H_3` leaves the exact original account
    // (2 cases); every other unseen byte change is refused by the later checks.
    assert_eq!(later_unchanged_after_csum_strip, 2);
    assert_eq!(
        later_refused + later_unchanged_after_csum_strip,
        raw_counts.passed_unseen
    );
    println!(
        "[BBQr HU raw -> later checks] tried={}, refused={}, unfinished={}, unchanged={}, passed_unseen_raw={} (later_refused={}, later_unchanged_csum_strip={})",
        raw_counts.tried,
        raw_counts.refused,
        raw_counts.unfinished,
        raw_counts.unchanged,
        raw_counts.passed_unseen,
        later_refused,
        later_unchanged_after_csum_strip
    );
}

/// Form without a checksum of its own #2: **BBQr `2U` (`Encoding::Base32` + `FileType::Text`)**
/// read by [`BbqrDecoder::for_text`].
///
/// - **Why it has no checksum:** BBQr `2` wraps unpadded RFC 4648 Base32 with no CRC, hash,
///   or series ID. Base32 only rejects non-alphabet characters, lengths whose `len % 8` is in
///   `{1, 3, 6}`, and non-zero trailing padding bits on the last character of a frame.
/// - **What gets through `BbqrDecoder::for_text`:**
///   1. Canonical Base32 character substitutions;
///   2. Single-character deletions when `(len - 1) % 8` lands in `{0, 2, 4, 5, 7}` with zero
///      padding bits (for example `8k -> 8k - 1` when the last byte's low 5 bits are `00000`,
///      such as trailing ASCII space `0x20` -> Base32 `'A'`);
///   3. Canonical adjacent Base32 swaps and canonical trailing truncations;
///   4. Cross-export splices of `B$2U03` frames (`WPKH_COMBINED_2_3` + `BIP84_COMBINED_2_3`).
/// - **Which later check catches it:** UTF-8 decoding + [`bip380_descriptor_checksum`] +
///   BIP 32 Base58Check + two-line `/0/*` == `/1/*` equality reject every altered payload
///   (and truncations that cleanly strip only the optional `#checksum` or second duplicate
///   branch line still yield the exact original account).
#[test]
fn unchecksummed_form_bbqr_2u_base32_text_records_unseen_edits_and_later_checks() {
    let b32_alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let orig_two = WPKH_TWO_LINE.as_bytes();
    let orig_combined = WPKH_COMBINED.as_bytes();
    let expected_cc = expected_coldcard_parsed_account();

    let mut raw_counts = Counts::default();
    let mut later_refused = 0usize;
    let mut later_unchanged_after_csum_strip = 0usize;

    let f_single = WPKH_TWO_2_1[0];
    for bad in single_string_damages(f_single, b32_alpha, b"bbqr-2u-1") {
        let mut d = BbqrDecoder::for_text();
        match d.receive(&bad) {
            Err(_) => raw_counts.record_refused(),
            Ok(()) => match d.result() {
                None => raw_counts.record_unfinished(),
                Some((_, bytes)) if bytes.as_slice() == orig_two => raw_counts.record_unchanged(),
                Some((_, bytes)) => {
                    raw_counts.record_passed_unseen();
                    match check_later_text_account(bytes) {
                        Err(_) => later_refused += 1,
                        Ok(acc) => {
                            assert_eq!(
                                acc, expected_cc,
                                "BBQr 2U single: altered payload gave a DIFFERENT account!\nframe: {bad}\ngot: {acc:?}"
                            );
                            later_unchanged_after_csum_strip += 1;
                        }
                    }
                }
            },
        }
    }

    let frames_a: Vec<String> = WPKH_COMBINED_2_3.iter().map(|s| (*s).to_string()).collect();
    let frames_b: Vec<String> = BIP84_COMBINED_2_3
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for seq in multi_frame_damages(&frames_a, &frames_b, b32_alpha, b"bbqr-2u-3") {
        let mut d = BbqrDecoder::for_text();
        let mut err = false;
        for f in &seq {
            if d.receive(f).is_err() {
                err = true;
                break;
            }
        }
        if err {
            raw_counts.record_refused();
        } else if let Some((_, bytes)) = d.result() {
            if bytes.as_slice() == orig_combined {
                raw_counts.record_unchanged();
            } else {
                raw_counts.record_passed_unseen();
                match check_later_text_account(bytes) {
                    Err(_) => later_refused += 1,
                    Ok(acc) => {
                        assert_eq!(
                            acc, expected_cc,
                            "BBQr 2U multi: altered sequence gave a DIFFERENT account!\nseq: {seq:?}\ngot: {acc:?}"
                        );
                        later_unchanged_after_csum_strip += 1;
                    }
                }
            }
        } else {
            raw_counts.record_unfinished();
        }
    }

    // Explicitly verify 1-character Base32 deletions on space-padded `"{WPKH_COMBINED} "`
    // (155 bytes = 31 * 5 -> 248 Base32 chars, ending in `'A'` because `' '` = 0x20 has low
    // 5 bits `00000`). Dropping *any* of the preceding 247 Base32 chars leaves length `247`
    // (`247 % 8 == 7`, 3 padding bits) ending in `'A'` (low 3 bits `000`), so all 247 pass
    // `BbqrDecoder::for_text()` unseen as bit-shifted bytes and are caught by BIP 380's checksum!
    let b32_sp = aegis_qr::text::base32_encode(format!("{WPKH_COMBINED} ").as_bytes());
    assert_eq!(b32_sp.len(), 248);
    assert!(b32_sp.ends_with('A'));
    let mut dropped_b32_altered_raw = 0usize;
    for drop_pos in 0..(b32_sp.len() - 1) {
        let mut candidate = String::from("B$2U0100");
        candidate.push_str(&b32_sp[..drop_pos]);
        candidate.push_str(&b32_sp[drop_pos + 1..]);
        let mut d = BbqrDecoder::for_text();
        d.receive(&candidate).unwrap();
        let (_, bytes) = d.result().unwrap();
        assert_ne!(bytes.as_slice(), orig_combined);
        dropped_b32_altered_raw += 1;
        assert!(
            check_later_text_account(bytes).is_err(),
            "1-char Base32 drop at {drop_pos} passed BIP 380 checksum"
        );
    }
    assert_eq!(dropped_b32_altered_raw, 247);

    assert!(raw_counts.passed_unseen > 2_000, "{raw_counts:?}");
    assert_eq!(
        later_refused + later_unchanged_after_csum_strip,
        raw_counts.passed_unseen
    );
    println!(
        "[BBQr 2U raw -> later checks] tried={}, refused={}, unfinished={}, unchanged={}, passed_unseen_raw={} (later_refused={}, later_unchanged_csum_strip={}, len0_1char_drops_altered_raw={})",
        raw_counts.tried,
        raw_counts.refused,
        raw_counts.unfinished,
        raw_counts.unchanged,
        raw_counts.passed_unseen,
        later_refused,
        later_unchanged_after_csum_strip,
        dropped_b32_altered_raw
    );
}

/// Form without a checksum of its own #3: **BBQr `ZU` (`Encoding::Zlib` raw DEFLATE
/// `wbits = -10` + Base32 + `FileType::Text`)** read by [`BbqrDecoder::for_text`].
///
/// - **Why it has no checksum:** Despite the `Zlib` variant name, Coinkite's BBQr `Z`
///   specifies *raw* RFC 1951 DEFLATE (`wbits = -10`) with no 2-byte zlib header, no
///   4-byte Adler-32 trailer (`RFC 1950`), and no gzip CRC-32 (`RFC 1952`).
/// - **What gets through `BbqrDecoder::for_text`:**
///   1. Base32 bit flips in compressed Huffman literals / lengths / distances that still
///      form a valid DEFLATE stream reaching end-of-block (`256`) with `BFINAL = 1`
///      within 4 MiB inflate cleanly to altered bytes (while bit flips in unused padding
///      bits *after* `EOB` in the final compressed byte inflate to the unchanged text!);
///   2. Cross-export splices of `B$ZU03` frames (`WPKH_TWO_Z_3` + `BIP84_TWO_Z_3`): 1 of
///      the 6 non-trivial 3-frame mixes inflates without error to garbled bytes. In 4
///      others the stream ends before the last frame does, which is refused.
/// - **Which later check catches it:** UTF-8 decoding + [`bip380_descriptor_checksum`] +
///   BIP 32 Base58Check + two-line `/0/*` == `/1/*` equality reject 100% of the altered
///   inflated outputs (`0` different accounts).
#[test]
fn unchecksummed_form_bbqr_zu_raw_deflate_text_records_unseen_edits_and_later_checks() {
    let b32_alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let orig_single = WPKH_COMBINED.as_bytes();
    let orig_two = WPKH_TWO_LINE.as_bytes();
    let expected_cc = expected_coldcard_parsed_account();

    let mut raw_counts = Counts::default();
    let mut later_refused = 0usize;

    // 1. Single-frame `WPKH_COMBINED_Z_1`: try ALL 31 other Base32 characters at every
    //    payload position `8..len` (in full), plus standard drops, swaps and cuts.
    let f0 = WPKH_COMBINED_Z_1[0];
    let mut single_damages = single_string_damages(f0, b32_alpha, b"bbqr-zu-1");
    for pos in 8..f0.len() {
        for &c in b32_alpha {
            if c != f0.as_bytes()[pos] {
                let mut s = String::with_capacity(f0.len());
                s.push_str(&f0[..pos]);
                s.push(c as char);
                s.push_str(&f0[pos + 1..]);
                single_damages.push(s);
            }
        }
    }

    for bad in &single_damages {
        let mut d = BbqrDecoder::for_text();
        match d.receive(bad) {
            Err(_) => raw_counts.record_refused(),
            Ok(()) => match d.result() {
                None => raw_counts.record_unfinished(),
                Some((_, bytes)) if bytes.as_slice() == orig_single => {
                    raw_counts.record_unchanged();
                }
                Some((_, bytes)) => {
                    raw_counts.record_passed_unseen();
                    match check_later_text_account(bytes) {
                        Err(_) => later_refused += 1,
                        Ok(acc) => assert_eq!(
                            acc, expected_cc,
                            "BBQr ZU single: altered deflate stream gave a DIFFERENT account!\nframe: {bad}\ngot: {acc:?}"
                        ),
                    }
                }
            },
        }
    }

    // 2. Multi-frame 3-part `WPKH_TWO_Z_3` mixed with 3-part `BIP84_TWO_Z_3`.
    let frames_a: Vec<String> = WPKH_TWO_Z_3.iter().map(|s| (*s).to_string()).collect();
    let frames_b: Vec<String> = BIP84_TWO_Z_3.iter().map(|s| (*s).to_string()).collect();
    let mut spliced_z_inflated = 0usize;
    for mask in 1..7usize {
        let mut d = BbqrDecoder::for_text();
        for i in 0..3 {
            let f = if (mask >> i) & 1 == 1 {
                &frames_b[i]
            } else {
                &frames_a[i]
            };
            let _ = d.receive(f);
        }
        if let Some((_, bytes)) = d.result() {
            spliced_z_inflated += 1;
            assert!(
                check_later_text_account(bytes).is_err(),
                "spliced B$ZU03 mask {mask} passed later checks"
            );
        }
    }
    assert_eq!(
        spliced_z_inflated, 1,
        "1 of 6 cross-export B$ZU03 mixes inflates cleanly without a transport checksum"
    );

    for seq in multi_frame_damages(&frames_a, &frames_b, b32_alpha, b"bbqr-zu-3") {
        let mut d = BbqrDecoder::for_text();
        let mut err = false;
        for f in &seq {
            if d.receive(f).is_err() {
                err = true;
                break;
            }
        }
        if err {
            raw_counts.record_refused();
        } else if let Some((_, bytes)) = d.result() {
            if bytes.as_slice() == orig_two {
                raw_counts.record_unchanged();
            } else {
                raw_counts.record_passed_unseen();
                match check_later_text_account(bytes) {
                    Err(_) => later_refused += 1,
                    Ok(acc) => assert_eq!(
                        acc, expected_cc,
                        "BBQr ZU multi: altered deflate sequence gave a DIFFERENT account!\nseq: {seq:?}\ngot: {acc:?}"
                    ),
                }
            }
        } else {
            raw_counts.record_unfinished();
        }
    }

    assert!(raw_counts.passed_unseen > 5_000, "{raw_counts:?}");
    assert!(
        raw_counts.unchanged > 8,
        "post-EOB unused bits in final DEFLATE byte + frame reorders yield unchanged bytes"
    );
    assert_eq!(later_refused, raw_counts.passed_unseen);
    println!(
        "[BBQr ZU raw -> later checks] tried={}, refused={}, unfinished={}, unchanged={}, passed_unseen_raw={} (later_refused={})",
        raw_counts.tried,
        raw_counts.refused,
        raw_counts.unfinished,
        raw_counts.unchanged,
        raw_counts.passed_unseen,
        later_refused
    );
}

/// Form without a checksum of its own #4: **Unchecksummed BIP 380 descriptor text and
/// SeedSigner / Krux bare key expressions (`[fp/purpose'/coin'/account']xpub...`,
/// classified by [`bare_key_script`]) carried inside BBQr `U`**.
///
/// - **Why part of the export has no checksum:** BIP 380 makes `#checksum` optional, and
///   bare `[fp/path]xpub` exports carry no outer descriptor checksum. Inside the `xpub`
///   or `zpub` body, BIP 32's 32-bit double-SHA-256 Base58Check checksum, `secp256k1`
///   curve validation, `depth == 3`, `child_number == account'` and version prefix catch
///   every edit to the key, chain code, depth, coin network and account index. However,
///   a depth-3 `xpub` records its depth-2 `parent_fingerprint`, *not* the depth-0
///   `master_fingerprint` (`aegis/phone-verifier.md` §4.1), and generic `xpub` version
///   bytes (`0488b21e`) do not distinguish BIP 44 (`44'`), BIP 49 (`49'`), BIP 84 (`84'`)
///   and BIP 86 (`86'`).
/// - **What gets through both `BbqrDecoder::for_text` AND descriptor / Base58Check parsing:**
///   1. On any unchecksummed descriptor or bare key (`wpkh([fp/84'/0'/0']xpub...)`,
///      `[fp/84'/0'/0']xpub...`, `[fp/84'/0'/0']zpub...`), changing a hex character of
///      `fp` to another non-zero 8-hex-digit fingerprint changes `master_fingerprint`
///      while preserving `xpub`;
///   2. On a bare key with generic `xpub` (`[fp/84'/0'/0']xpub...`), a 1-nibble edit in
///      `84'` can turn `"84"` into `"86"` (`'4'` -> `'6'`, `P2tr`) or `"44"` (`'8'` ->
///      `'4'`, `P2pkh`) via [`bare_key_script`] on the same `xpub` (whereas on SLIP-132
///      `zpub`, [`bare_key_script`] enforces `script == P2wpkh` and refuses both!).
/// - **Which later check catches each:**
///   - Changed `master_fingerprint`: caught by §4.1 fingerprint comparison on signers
///     that display it, by §4.5 spare-signer backup check (`Difference::Fingerprint`),
///     and before any payment approval by **§5.1#6 PSBT derivation verification** in
///     `aegis-check` (which requires every `BIP32_DERIVATION` / `TAP_BIP32_DERIVATION`
///     entry to match the enrolled master fingerprint and REJECTs the wallet's PSBTs).
///   - Changed `84'` -> `86'` (`P2tr`) or `84'` -> `44'` (`P2pkh`) on bare generic `xpub`:
///     `44'` (`P2pkh`) is refused outright by v1 enrollment (`aegis-jni::parse_descriptor`
///     accepts only `wpkh` and `tr`), and both `86'` and `44'` are caught at §4.1 setup
///     when comparing receive address `0/0` (and path) on the signer (`bc1p...` / `1...`
///     vs `bc1q...`), at §4.5 backup check (`Script type` and `Account path`), and at
///     §5.1#3 / §5.1#6 in `aegis-check`.
#[test]
fn unchecksummed_form_descriptor_without_bip380_checksum_and_bare_key_in_bbqr_u() {
    let hex_alpha = b"0123456789ABCDEF";
    let unchecksummed_wpkh = format!("wpkh([37b5eed4/84'/0'/0']{BCR_XPUB_84})");
    let bare_generic_xpub = format!("[37b5eed4/84'/0'/0']{BCR_XPUB_84}");
    let bare_slip132_zpub = format!("[73c5da0a/84'/0'/0']{BIP84_SPEC_ZPUB}");

    let cases = [
        (
            "BBQr HU unchecksummed wpkh(...) descriptor",
            &unchecksummed_wpkh,
            false,
        ),
        ("BBQr HU bare [fp/84'/0'/0']xpub", &bare_generic_xpub, true),
        (
            "BBQr HU bare [fp/84'/0'/0']zpub (SLIP-132)",
            &bare_slip132_zpub,
            false,
        ),
    ];

    for (label, plain_text, allows_bare_purpose_flip) in cases {
        let frames = aegis_qr::bbqr::split(
            plain_text.as_bytes(),
            FileType::Text,
            aegis_qr::bbqr::Encoding::Hex,
            1000,
        )
        .unwrap();
        assert_eq!(frames.len(), 1);
        let f0 = &frames[0];
        let expected = check_later_text_account(plain_text.as_bytes()).unwrap();

        // Exhaustive all-15-hex-digit substitutions across every payload nibble `8..f0.len()`,
        // plus all 1-char drops, neighbour swaps, and end cuts.
        let mut damages = single_string_damages(f0, hex_alpha, label.as_bytes());
        for pos in 8..f0.len() {
            for &h in hex_alpha {
                if h != f0.as_bytes()[pos] {
                    let mut s = String::with_capacity(f0.len());
                    s.push_str(&f0[..pos]);
                    s.push(h as char);
                    s.push_str(&f0[pos + 1..]);
                    damages.push(s);
                }
            }
        }

        let mut raw_counts = Counts::default();
        let mut parser_refused = 0usize;
        let mut parser_unchanged = 0usize;
        let mut fp_only_changes = 0usize;
        let mut bare_purpose_86_flips = 0usize;
        let mut bare_purpose_44_flips = 0usize;

        for bad in &damages {
            let mut d = BbqrDecoder::for_text();
            match d.receive(bad) {
                Err(_) => raw_counts.record_refused(),
                Ok(()) => match d.result() {
                    None => raw_counts.record_unfinished(),
                    Some((_, bytes)) if bytes.as_slice() == plain_text.as_bytes() => {
                        raw_counts.record_unchanged();
                    }
                    Some((_, bytes)) => {
                        raw_counts.record_passed_unseen();
                        match check_later_text_account(bytes) {
                            Err(_) => parser_refused += 1,
                            Ok(got) if got == expected => {
                                // Equivalent ASCII representation (e.g. upper/lower hex in fp,
                                // `'` -> `h` hardening marker, or surrounding whitespace).
                                parser_unchanged += 1;
                            }
                            Ok(got) => {
                                // Must NEVER alter the BIP 32 public key, chain code, depth,
                                // parent fingerprint, child_number, or coin network!
                                assert_eq!(
                                    got.xpub, expected.xpub,
                                    "{label}: xpub changed without Base58Check catching it! frame={bad}"
                                );
                                assert_eq!(got.network, expected.network);
                                if got.master_fingerprint != expected.master_fingerprint {
                                    assert_eq!(got.script, expected.script);
                                    assert_eq!(got.account_path, expected.account_path);
                                    fp_only_changes += 1;
                                } else if got.script == AccountScript::P2tr
                                    && got.account_path == vec![86 | HARDENED, HARDENED, HARDENED]
                                {
                                    assert!(
                                        allows_bare_purpose_flip,
                                        "{label}: unexpected 84'->86' flip on {bad}"
                                    );
                                    bare_purpose_86_flips += 1;
                                } else if got.script == AccountScript::P2pkh
                                    && got.account_path == vec![44 | HARDENED, HARDENED, HARDENED]
                                {
                                    assert!(
                                        allows_bare_purpose_flip,
                                        "{label}: unexpected 84'->44' flip on {bad}"
                                    );
                                    bare_purpose_44_flips += 1;
                                } else {
                                    panic!(
                                        "{label}: unexpected altered account got through!\nframe: {bad}\nexpected: {expected:?}\ngot: {got:?}"
                                    );
                                }
                            }
                        }
                    }
                },
            }
        }

        assert!(
            fp_only_changes > 0,
            "{label}: expected fingerprint hex edits to pass Base58Check"
        );
        if allows_bare_purpose_flip {
            assert!(
                bare_purpose_86_flips > 0 && bare_purpose_44_flips > 0,
                "{label}: expected '4'->'6' (86') and '8'->'4' (44') in [fp/84'/0'/0']xpub"
            );
        } else {
            assert_eq!(
                bare_purpose_86_flips + bare_purpose_44_flips,
                0,
                "{label}: wpkh(...) wrapper and SLIP-132 zpub must refuse 84'->86'/44'"
            );
        }
        assert_eq!(
            parser_refused
                + parser_unchanged
                + fp_only_changes
                + bare_purpose_86_flips
                + bare_purpose_44_flips,
            raw_counts.passed_unseen
        );
        println!(
            "[{label}] tried={}, raw_refused={}, raw_unchanged={}, raw_passed_unseen={} -> parser_refused={}, parser_unchanged={}, fp_only_changes={} (caught by §4.5/§5.1#6), bare_84_to_86={}, bare_84_to_44={} (caught by v1 filter, §4.1 addr 0/0, §4.5, §5.1)",
            raw_counts.tried,
            raw_counts.refused,
            raw_counts.unchanged,
            raw_counts.passed_unseen,
            parser_refused,
            parser_unchanged,
            fp_only_changes,
            bare_purpose_86_flips,
            bare_purpose_44_flips
        );
    }
}
