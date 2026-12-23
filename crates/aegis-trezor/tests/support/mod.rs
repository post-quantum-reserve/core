//! Test support, independent of the crate's own framing and encoding: packets
//! and protobuf fields written from brief §§3 and 4, a software wallet with
//! known keys, and a fake device that rebuilds and signs what it is told.
#![allow(dead_code)]

use aegis_check::address::{decode_address, Network};
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::*;
use aegis_check::state::{Confirmed, External, Method, State, Store};
use aegis_check::time::Clocks;
use aegis_check::tx::{self, Tx, TxIn};
use aegis_check::{relay, sighash};
use aegis_trezor::{End, Event, Packet, Plan, PlanError, Session, Step};
use hmac::{Hmac, Mac};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{ProjectivePoint, Scalar};
use sha2::{Digest, Sha256, Sha512};

pub const H: u32 = 0x8000_0000;
pub const NOW: u64 = 1_800_000_000;
pub const FP: [u8; 4] = [0xa5, 0x0e, 0x91, 0x5c];

/// Bytes from hex; spaces separate fields for the reader.
pub fn hex(s: &str) -> Vec<u8> {
    let s = s.replace(' ', "");
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------- Packets

pub fn packets(kind: u16, body: &[u8]) -> Vec<[u8; 64]> {
    let mut all = vec![b'#', b'#'];
    all.extend(kind.to_be_bytes());
    all.extend((body.len() as u32).to_be_bytes());
    all.extend(body);
    all.chunks(63)
        .map(|c| {
            let mut p = [0u8; 64];
            p[0] = b'?';
            p[1..=c.len()].copy_from_slice(c);
            p
        })
        .collect()
}

/// Join raw packets into `(type, body)` messages. Devices leave old bytes in
/// the padding (the recordings show it), so it is ignored here.
pub fn messages<'a>(ps: impl IntoIterator<Item = &'a [u8; 64]>) -> Vec<(u16, Vec<u8>)> {
    let mut out = vec![];
    let mut it = ps.into_iter();
    while let Some(p) = it.next() {
        assert_eq!(&p[..3], b"?##");
        let kind = u16::from_be_bytes([p[3], p[4]]);
        let len = u32::from_be_bytes(p[5..9].try_into().unwrap()) as usize;
        let mut body = p[9..].to_vec();
        while body.len() < len {
            let n = it.next().expect("whole message");
            assert_eq!(n[0], b'?');
            body.extend(&n[1..]);
        }
        body.truncate(len);
        out.push((kind, body));
    }
    out
}

/// The host's messages, each exactly as this file would frame it, so with
/// zero padding.
pub fn sent(ps: &[Packet]) -> Vec<(u16, Vec<u8>)> {
    let out = messages(ps.iter().map(Packet::as_bytes));
    let framed: Vec<_> = out.iter().flat_map(|(k, b)| packets(*k, b)).collect();
    assert!(framed.iter().eq(ps.iter().map(Packet::as_bytes)));
    out
}

// ---------------------------------------------------------------- Protobuf

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum V {
    I(u64),
    B(Vec<u8>),
}

fn varint(mut v: u64) -> Vec<u8> {
    let mut o = vec![];
    loop {
        let b = (v % 128) as u8;
        v /= 128;
        if v == 0 {
            o.push(b);
            return o;
        }
        o.push(b + 128);
    }
}

pub fn i(field: u64, v: u64) -> Vec<u8> {
    [varint(field * 8), varint(v)].concat()
}

pub fn b(field: u64, v: &[u8]) -> Vec<u8> {
    [varint(field * 8 + 2), varint(v.len() as u64), v.to_vec()].concat()
}

pub fn fields(mut s: &[u8]) -> Vec<(u64, V)> {
    fn num(s: &mut &[u8]) -> u64 {
        let (mut v, mut m) = (0u64, 0);
        loop {
            let c = s[0];
            *s = &s[1..];
            v |= u64::from(c % 128) << m;
            m += 7;
            if c < 128 {
                return v;
            }
        }
    }
    let mut out = vec![];
    while !s.is_empty() {
        let k = num(&mut s);
        out.push(match k % 8 {
            0 => (k / 8, V::I(num(&mut s))),
            2 => {
                let n = num(&mut s) as usize;
                let v = s[..n].to_vec();
                s = &s[n..];
                (k / 8, V::B(v))
            }
            w => panic!("wire type {w}"),
        });
    }
    out
}

pub fn get(f: &[(u64, V)], n: u64) -> &V {
    let v: Vec<_> = f.iter().filter(|x| x.0 == n).collect();
    assert_eq!(v.len(), 1, "field {n} once");
    &v[0].1
}
pub fn int(f: &[(u64, V)], n: u64) -> u64 {
    match get(f, n) {
        V::I(v) => *v,
        _ => panic!("field {n} is not an integer"),
    }
}
pub fn bytes(f: &[(u64, V)], n: u64) -> Vec<u8> {
    match get(f, n) {
        V::B(v) => v.clone(),
        _ => panic!("field {n} is not bytes"),
    }
}

// ---------------------------------------------------------------- Device messages

pub const SAFE3: &[u8] = b"T3B1";

/// Features of an unlocked, healthy Safe 3, as `(field, value)` pairs, so a
/// test can change or drop one.
pub fn healthy() -> Vec<(u64, V)> {
    vec![
        (2, V::I(2)),
        (3, V::I(8)),
        (4, V::I(9)),
        (8, V::I(0)),
        (12, V::I(1)),
        (16, V::I(1)),
        (19, V::I(0)),
        (21, V::B(b"Safe 3".to_vec())),
        (27, V::I(0)),
        (28, V::I(0)),
        (29, V::I(0)),
        (30, V::I(1)),
        (30, V::I(17)),
        (44, V::B(SAFE3.to_vec())),
    ]
}

pub fn encode(f: &[(u64, V)]) -> Vec<u8> {
    f.iter()
        .flat_map(|(n, v)| match v {
            V::I(v) => i(*n, *v),
            V::B(v) => b(*n, v),
        })
        .collect()
}

pub fn set(f: &[(u64, V)], n: u64, v: Option<V>) -> Vec<(u64, V)> {
    let mut out: Vec<_> = f.iter().filter(|x| x.0 != n).cloned().collect();
    out.extend(v.map(|v| (n, v)));
    out
}

pub fn model_one() -> Vec<(u64, V)> {
    let f = set(&healthy(), 44, Some(V::B(b"T1B1".to_vec())));
    let f = set(&f, 30, Some(V::I(1)));
    let f = set(&f, 2, Some(V::I(1)));
    set(&f, 3, Some(V::I(12)))
}

/// Give the session one whole device message.
pub fn give(s: &mut Session, kind: u16, body: &[u8]) -> Step {
    let ps = packets(kind, body);
    let (last, first) = ps.split_last().unwrap();
    for p in first {
        let step = s.receive(p).unwrap();
        assert!(step.send.is_empty() && step.events.is_empty(), "{step:?}");
    }
    s.receive(last).unwrap()
}

/// [`give`], where the answer is tested elsewhere.
pub fn feed(s: &mut Session, kind: u16, body: &[u8]) {
    let _ = give(s, kind, body);
}

/// The end an immediate refusal reports, with nothing sent.
pub fn ended(step: &Step) -> &End {
    assert!(step.send.is_empty(), "nothing sent");
    match step.events.last() {
        Some(Event::Ended(e)) => e,
        e => panic!("not ended: {e:?}"),
    }
}

/// The end a refusal reports while it sends Cancel (type 20, empty).
pub fn stopping(step: &Step) -> &End {
    assert_eq!(sent(&step.send), [(20, vec![])]);
    match &step.events[..] {
        [Event::Stopping(e)] => e,
        e => panic!("not stopping: {e:?}"),
    }
}

// ---------------------------------------------------------------- Software wallet

/// An account private key with its enrollment.
#[derive(Clone)]
pub struct Wallet {
    pub key: Scalar,
    pub code: [u8; 32],
    pub enrollment: Enrollment,
}

fn point(k: &Scalar) -> [u8; 33] {
    let p = (ProjectivePoint::GENERATOR * k).to_affine();
    p.to_encoded_point(true).as_bytes().try_into().unwrap()
}

pub fn wallet(kind: ScriptKind) -> Wallet {
    let key = Scalar::from(0x1234_5678_9abc_def1u64);
    let code = [0x5a; 32];
    let purpose = if kind == ScriptKind::P2tr { 86 } else { 84 };
    Wallet {
        key,
        code,
        enrollment: Enrollment {
            kind,
            xpub: Xpub {
                version: [0x04, 0x35, 0x87, 0xcf],
                depth: 3,
                parent_fingerprint: [0x01, 0x02, 0x03, 0x84],
                child_number: H,
                chain_code: code,
                key: point(&key),
            },
            fingerprint: FP,
            account_path: vec![purpose + H, 1 + H, H],
        },
    }
}

/// Base58Check, for the text form of an account key.
pub fn base58check(raw: &[u8]) -> String {
    let mut raw = raw.to_vec();
    let c = Sha256::digest(Sha256::digest(&raw));
    raw.extend(&c[..4]);
    let mut digits = vec![];
    while raw.iter().any(|x| *x != 0) {
        let mut rem = 0u32;
        for x in raw.iter_mut() {
            let v = rem * 256 + u32::from(*x);
            *x = (v / 58) as u8;
            rem = v % 58;
        }
        digits.push(rem as usize);
    }
    let abc = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    digits.iter().rev().map(|d| abc[*d] as char).collect()
}

pub fn xpub_text(x: &Xpub) -> String {
    let mut raw = x.version.to_vec();
    raw.push(x.depth);
    raw.extend(x.parent_fingerprint);
    raw.extend(x.child_number.to_be_bytes());
    raw.extend(x.chain_code);
    raw.extend(x.key);
    base58check(&raw)
}

/// The nested node's fields, for the PublicKey message.
pub fn node(x: &Xpub) -> Vec<(u64, V)> {
    vec![
        (1, V::I(x.depth.into())),
        (2, V::I(u32::from_be_bytes(x.parent_fingerprint).into())),
        (3, V::I(x.child_number.into())),
        (4, V::B(x.chain_code.to_vec())),
        (6, V::B(x.key.to_vec())),
    ]
}

pub fn public_key(e: &Enrollment) -> Vec<(u64, V)> {
    vec![
        (1, V::B(encode(&node(&e.xpub)))),
        (2, V::B(xpub_text(&e.xpub).into_bytes())),
        (3, V::I(u32::from_be_bytes(e.fingerprint).into())),
    ]
}

impl Wallet {
    fn child(&self, i: u32) -> Wallet {
        let mut mac = Hmac::<Sha512>::new_from_slice(&self.code).unwrap();
        mac.update(&point(&self.key));
        mac.update(&i.to_be_bytes());
        let o = mac.finalize().into_bytes();
        let il: [u8; 32] = o[..32].try_into().unwrap();
        let mut w = self.clone();
        w.key += Scalar::from_repr(il.into()).unwrap();
        w.code.copy_from_slice(&o[32..]);
        w
    }

    pub fn script(&self, chain: u32, index: u32) -> Vec<u8> {
        let c = if chain == 0 {
            Chain::External
        } else {
            Chain::Internal
        };
        self.enrollment.derive(c, index).unwrap().script
    }

    /// Sign input `n`; returns the witness stack.
    fn sign(&self, path: &[u32], t: &Tx, n: usize, spent: &[TxOut]) -> Vec<Vec<u8>> {
        assert_eq!(path[..3], self.enrollment.account_path[..]);
        let mut k = self.child(path[3]).child(path[4]).key;
        if self.enrollment.kind == ScriptKind::P2wpkh {
            let code = sighash::p2wpkh_script_code(&spent[n].script[2..]);
            let h = sighash::bip143(t, n, &code, spent[n].value, 1).unwrap();
            let sk = k256::ecdsa::SigningKey::from_bytes(&k.to_bytes()).unwrap();
            let sig: k256::ecdsa::Signature =
                k256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(&sk, &h).unwrap();
            let sig = sig.normalize_s().unwrap_or(sig);
            let mut der = sig.to_der().as_bytes().to_vec();
            der.push(1);
            return vec![der, point(&k).to_vec()];
        }
        // BIP 341 key path: even-y internal key, tweaked, even-y output key.
        if point(&k)[0] == 3 {
            k = -k;
        }
        let tag = Sha256::digest(b"TapTweak");
        let mut h = Sha256::new();
        h.update(tag);
        h.update(tag);
        h.update(&point(&k)[1..]);
        let tweak: [u8; 32] = h.finalize().into();
        k += Scalar::from_repr(tweak.into()).unwrap();
        let sk = k256::schnorr::SigningKey::from_bytes(&k.to_bytes()).unwrap();
        let h = sighash::bip341(t, n, spent, 0).unwrap();
        vec![sk.sign_raw(&h, &[0; 32]).unwrap().to_bytes().to_vec()]
    }
}

// ---------------------------------------------------------------- A payment

pub struct Mem;
impl Store for Mem {
    type Error = ();
    fn commit(&mut self, _: &State) -> Result<(), ()> {
        Ok(())
    }
}

/// A payment the owner's rules MATCH, with everything a plan needs.
#[derive(Clone)]
pub struct Payment {
    pub enrollment: Enrollment,
    pub network: Network,
    pub unsigned: Tx,
    pub funding: Vec<Tx>,
    pub payee: Vec<u8>,
    pub fee_cap: u64,
}

impl Payment {
    pub fn psbt(&self) -> Psbt {
        let t = &self.unsigned;
        let prev = |i: &TxIn| self.funding.iter().find(|f| f.txid() == i.prevout.txid);
        Psbt {
            psbt_version: 0,
            global_keys: vec![GlobalKey::UnsignedTx],
            txid: t.txid(),
            tx_version: t.version,
            locktime: t.locktime,
            inputs: t
                .inputs
                .iter()
                .map(|i| Input {
                    prevout: i.prevout,
                    sequence: i.sequence,
                    keys: vec![InputKey::NonWitnessUtxo, InputKey::WitnessUtxo],
                    non_witness_utxo: prev(i).map(|f| PrevTx {
                        txid: f.txid(),
                        outputs: f.outputs.clone(),
                    }),
                    witness_utxo: prev(i).map(|f| f.outputs[i.prevout.vout as usize].clone()),
                    sighash: None,
                    derivations: vec![],
                    tap_internal_key: None,
                })
                .collect(),
            outputs: t
                .outputs
                .iter()
                .map(|o| Output {
                    txout: o.clone(),
                    keys: vec![],
                    derivations: vec![],
                    tap_internal_key: None,
                })
                .collect(),
        }
    }

    /// Confirm in the state layer; returns the permit and the context after.
    pub fn confirm(&self) -> (aegis_check::state::ShowQr, Context, Psbt) {
        let p = self.psbt();
        let none = PerChain {
            external: None,
            internal: None,
        };
        let window = PerChain {
            external: 20,
            internal: 20,
        };
        let account = self.enrollment.account(none, window);
        let then = NOW - 30 * 86_400;
        let mut st = State::new(Rules {
            fee_rate_cap: 1_000,
            fee_cap: self.fee_cap,
            payment_cap: 1 << 50,
            day_cap: 1 << 50,
            month_cap: 1 << 50,
            allow_rbf: true,
        });
        st.add_payee(
            &mut Mem,
            &account,
            "payee".into(),
            self.payee.clone(),
            Method::Scanned,
            86_400,
            Clocks::new(then, then),
        )
        .unwrap();
        let prevouts = self.unsigned.inputs.iter().map(|i| i.prevout);
        let ext = External {
            now: NOW,
            account,
            chain: ChainState {
                tip: 200,
                synced_at: NOW - 60,
                utxos: vec![],
                used: vec![],
                reserved: vec![],
                confirmations: prevouts.map(|o| (o, 6)).collect(),
                mtp: NOW - 3600,
            },
            intended: None,
        };
        let permit = match st.confirm(&mut Mem, ext.clone(), &p) {
            Ok(Confirmed::Show(q)) => q,
            e => panic!("not a MATCH: {e:?}"),
        };
        let ctx = st.context(ext, &p);
        (permit, ctx, p)
    }

    pub fn plan_with(&self, prev: &[Tx]) -> Result<Plan, PlanError> {
        let (permit, ctx, p) = self.confirm();
        Plan::new(permit, &ctx, &p, &self.enrollment, self.network, prev)
    }

    pub fn plan(&self) -> Plan {
        self.plan_with(&self.funding).unwrap()
    }

    pub fn spent(&self) -> Vec<TxOut> {
        let f = |i: &TxIn| {
            let t = self.funding.iter().find(|f| f.txid() == i.prevout.txid);
            t.unwrap().outputs[i.prevout.vout as usize].clone()
        };
        self.unsigned.inputs.iter().map(f).collect()
    }
}

pub fn payee_script() -> Vec<u8> {
    [vec![0x00, 0x14], (1..=20).collect()].concat()
}

/// Two inputs from two transactions, paying the payee, then `rest`.
pub fn payment(w: &Wallet, rest: &[(Vec<u8>, u64)]) -> Payment {
    let fund = |seed: u8, vout: usize, script: Vec<u8>, value: u64| {
        let mut outputs = vec![
            TxOut {
                value: 777,
                script: vec![0x51],
            };
            vout
        ];
        outputs.push(TxOut { value, script });
        Tx {
            version: 2,
            inputs: vec![TxIn {
                prevout: OutPoint {
                    txid: [seed; 32],
                    vout: 3,
                },
                script_sig: vec![seed; usize::from(seed)],
                sequence: 0xffff_fffe,
                witness: vec![vec![1, 2, 3]],
            }],
            outputs,
            locktime: u32::from(seed) * 7,
        }
    };
    let funding = vec![
        fund(0, 0, w.script(0, 0), 60_000),
        fund(5, 2, w.script(1, 1), 50_000),
    ];
    let inputs = [(0usize, 0u32), (1, 2)]
        .iter()
        .map(|(n, vout)| TxIn {
            prevout: OutPoint {
                txid: funding[*n].txid(),
                vout: *vout,
            },
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![],
        })
        .collect();
    let mut outputs = vec![TxOut {
        value: 50_000,
        script: payee_script(),
    }];
    outputs.extend(rest.iter().map(|(script, value)| TxOut {
        value: *value,
        script: script.clone(),
    }));
    Payment {
        enrollment: w.enrollment.clone(),
        network: Network::Regtest,
        unsigned: Tx {
            version: 2,
            inputs,
            outputs,
            locktime: 150,
        },
        funding,
        payee: payee_script(),
        fee_cap: 100_000,
    }
}

/// The same inputs moved to one of the owner's own receive addresses. The
/// rules allow that only on its own, without a payee.
pub fn move_to_self(w: &Wallet, index: u32) -> Payment {
    let mut p = payment(w, &[]);
    p.unsigned.outputs = vec![TxOut {
        value: 109_000,
        script: w.script(0, index),
    }];
    p
}

// ---------------------------------------------------------------- Driving a session

/// The host's last message and the events that came with it.
pub fn one(step: &Step) -> (u16, Vec<u8>) {
    let m = sent(&step.send);
    assert_eq!(m.len(), 1, "{step:?}");
    m[0].clone()
}

/// Start signing and answer up to SignTx, which is returned.
pub fn open_signing(p: &Payment) -> (Session, Vec<(u64, V)>) {
    let (mut s, init) = Session::sign(p.plan());
    assert_eq!(sent(&init), [(0, vec![])]);
    let step = give(&mut s, 17, &encode(&healthy()));
    assert_eq!(one(&step).0, 11);
    let step = give(&mut s, 12, &encode(&public_key(&p.enrollment)));
    let (kind, body) = one(&step);
    assert_eq!(kind, 15);
    (s, fields(&body))
}

/// A TxRequest body.
pub fn request(kind: u64, index: Option<u64>, prev: Option<&[u8]>, results: &[u8]) -> Vec<u8> {
    let mut d = vec![];
    if let Some(n) = index {
        d.extend(i(1, n));
    }
    if let Some(t) = prev {
        d.extend(b(2, t));
    }
    [i(1, kind), b(2, &d), b(3, results)].concat()
}

/// Send a TxRequest and return the fields inside TxAck field 1.
pub fn ask(s: &mut Session, req: &[u8]) -> Vec<(u64, V)> {
    let step = give(s, 21, req);
    assert!(step.events.is_empty(), "{step:?}");
    let (kind, body) = one(&step);
    assert_eq!(kind, 22);
    let f = fields(&body);
    assert_eq!(f.len(), 1);
    fields(&bytes(&f, 1))
}

pub fn display(txid: &[u8; 32]) -> [u8; 32] {
    let mut t = *txid;
    t.reverse();
    t
}

fn flip(v: Vec<u8>) -> [u8; 32] {
    display(&v.try_into().unwrap())
}

/// A software device: it learns the payment only from the host's replies,
/// checks the previous transactions by hash, signs, and returns the pieces of
/// the transaction. `results` are the bodies of the results of its last
/// requests, one signature each.
pub struct Fake {
    pub tx: Tx,
    pub witnesses: Vec<Vec<Vec<u8>>>,
    /// The outputs it would show the owner (all but change).
    pub shown: Vec<(String, u64)>,
}

pub fn learn(s: &mut Session, w: &Wallet, sign_tx: &[(u64, V)], network: Network) -> Fake {
    let kind = w.enrollment.kind;
    let taproot = kind == ScriptKind::P2tr;
    let (n_out, n_in) = (int(sign_tx, 1), int(sign_tx, 2));
    let mut t = Tx {
        version: int(sign_tx, 4) as u32,
        inputs: vec![],
        outputs: vec![],
        locktime: int(sign_tx, 5) as u32,
    };
    let (mut paths, mut spent, mut shown) = (vec![], vec![], vec![]);
    let path = |f: &[(u64, V)], n: u64| -> Vec<u32> {
        f.iter()
            .filter(|x| x.0 == n)
            .map(|x| match x.1 {
                V::I(v) => v as u32,
                _ => panic!(),
            })
            .collect()
    };
    let key_script = |p: &[u32]| w.script(p[3], p[4]);
    for n in 0..n_in {
        let f = fields(&bytes(&ask(s, &request(0, Some(n), None, &[])), 2));
        assert_eq!(int(&f, 6), if taproot { 5 } else { 3 });
        t.inputs.push(TxIn {
            prevout: OutPoint {
                txid: flip(bytes(&f, 2)),
                vout: int(&f, 3) as u32,
            },
            script_sig: vec![],
            sequence: int(&f, 5) as u32,
            witness: vec![],
        });
        paths.push(path(&f, 1));
        spent.push(TxOut {
            value: int(&f, 8),
            script: key_script(&path(&f, 1)),
        });
    }
    for n in 0..n_out {
        let f = fields(&bytes(&ask(s, &request(1, Some(n), None, &[])), 5));
        let value = int(&f, 3);
        let script = if f.iter().any(|x| x.0 == 1) {
            assert_eq!(int(&f, 4), 0);
            let a = String::from_utf8(bytes(&f, 1)).unwrap();
            shown.push((a.clone(), value));
            decode_address(network, &a).unwrap()
        } else {
            assert_eq!(int(&f, 4), if taproot { 6 } else { 4 });
            key_script(&path(&f, 2))
        };
        t.outputs.push(TxOut { value, script });
    }
    if !taproot {
        for (n, i) in t.inputs.iter().enumerate() {
            let prev = previous(s, &i.prevout.txid);
            assert_eq!(prev.txid(), i.prevout.txid);
            assert_eq!(prev.outputs[i.prevout.vout as usize], spent[n]);
        }
    }
    let witnesses = (0..t.inputs.len())
        .map(|n| w.sign(&paths[n], &t, n, &spent))
        .collect();
    Fake {
        tx: t,
        witnesses,
        shown,
    }
}

/// Ask for every part of a previous transaction.
pub fn previous(s: &mut Session, txid: &[u8; 32]) -> Tx {
    let id = display(txid);
    let m = ask(s, &request(2, None, Some(&id), &[]));
    let mut t = Tx {
        version: int(&m, 1) as u32,
        inputs: vec![],
        outputs: vec![],
        locktime: int(&m, 4) as u32,
    };
    for n in 0..int(&m, 6) {
        let f = fields(&bytes(&ask(s, &request(0, Some(n), Some(&id), &[])), 2));
        t.inputs.push(TxIn {
            prevout: OutPoint {
                txid: flip(bytes(&f, 2)),
                vout: int(&f, 3) as u32,
            },
            script_sig: bytes(&f, 4),
            sequence: int(&f, 5) as u32,
            witness: vec![],
        });
    }
    for n in 0..int(&m, 7) {
        let f = fields(&bytes(&ask(s, &request(1, Some(n), Some(&id), &[])), 3));
        t.outputs.push(TxOut {
            value: int(&f, 1),
            script: bytes(&f, 2),
        });
    }
    t
}

impl Fake {
    /// Results carrying input `n`'s signature and the bytes given.
    pub fn result(&self, n: usize, chunk: &[u8]) -> Vec<u8> {
        [i(1, n as u64), b(2, &self.witnesses[n][0]), b(3, chunk)].concat()
    }

    /// The signed transaction as the pieces that come with each signature: all
    /// up to and including witness 0 first, then one witness each.
    pub fn pieces(&self) -> Vec<Vec<u8>> {
        let mut t = self.tx.clone();
        for (i, w) in t.inputs.iter_mut().zip(&self.witnesses) {
            i.witness = w.clone();
        }
        let full = t.serialize();
        let mut rest = full.len() - 4;
        let mut out = vec![];
        for (n, w) in self.witnesses.iter().enumerate().rev() {
            let mut s = vec![w.len() as u8];
            w.iter().for_each(|x| tx::write_var_bytes(&mut s, x));
            if n == 0 {
                out.push(full[..rest].to_vec());
            } else {
                assert!(full[..rest].ends_with(&s));
                rest -= s.len();
                out.push(s);
            }
        }
        out.reverse();
        out.last_mut().unwrap().extend(&full[full.len() - 4..]);
        out
    }

    /// Finish the exchange with these pieces, asking for an input in between.
    pub fn finish(&self, s: &mut Session, pieces: &[Vec<u8>]) -> Step {
        let last = pieces.len() - 1;
        for (n, p) in pieces[..last].iter().enumerate() {
            ask(s, &request(0, Some(0), None, &self.result(n, p)));
        }
        give(
            s,
            21,
            &request(3, None, None, &self.result(last, &pieces[last])),
        )
    }
}

/// The unsigned transaction, as the checker rebuilds it.
pub fn unsigned(p: &Psbt) -> Tx {
    relay::unsigned_tx(p)
}
