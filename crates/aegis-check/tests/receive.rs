//! The address the Receive screen offers next (`aegis/phone-verifier.md`
//! §4.4), through [`State::give_out`].
//!
//! The account is a table of toy scripts, external index `i` holding
//! `[0, i as u16]`, so every expected index below is worked by hand from §4.4's
//! limits (20 addresses, the window in force). Real addresses are checked in
//! `aegis-jni`'s `app_flow.rs`.

use aegis_check::receive::MAX_RECEIVE_GAP;
use aegis_check::rules::*;
use aegis_check::state::*;
use aegis_check::time::Clocks;

const NOW: u64 = 1_800_000_000;
const T: Clocks = Clocks::new(NOW, NOW);

#[derive(Default)]
struct Mem(Vec<State>);

impl Store for Mem {
    type Error = ();
    fn commit(&mut self, s: &State) -> Result<(), ()> {
        self.0.push(s.clone());
        Ok(())
    }
}

struct Broken;

impl Store for Broken {
    type Error = &'static str;
    fn commit(&mut self, _: &State) -> Result<(), &'static str> {
        Err("disk full")
    }
}

fn script(c: Chain, i: u32) -> Bytes {
    let [hi, lo] = (i as u16).to_be_bytes();
    vec![u8::from(c == Chain::Internal), hi, lo]
}

fn ext(i: u32) -> Bytes {
    script(Chain::External, i)
}

fn exts(ix: &[u32]) -> Vec<Bytes> {
    ix.iter().map(|&i| ext(i)).collect()
}

/// Keys far past every limit, so only `give_out`'s own limits stop it.
/// Internal ones come first: they must never be offered.
fn account(highest: Option<u32>) -> Account {
    let keys = [Chain::Internal, Chain::External]
        .into_iter()
        .flat_map(|chain| {
            (0..1100).map(move |index| DerivedKey {
                chain,
                index,
                script: script(chain, index),
                origin: KeyOrigin {
                    key: Vec::new(),
                    fingerprint: [0; 4],
                    path: Vec::new(),
                },
            })
        })
        .collect();
    Account {
        kind: ScriptKind::P2wpkh,
        fingerprint: [0; 4],
        keys,
        highest_used: PerChain {
            external: highest,
            internal: None,
        },
        window: PerChain {
            external: 1000,
            internal: 1000,
        },
    }
}

fn state(window: u32) -> State {
    let mut s = State::new(Rules {
        fee_rate_cap: 50,
        fee_cap: 50_000,
        payment_cap: 1_000_000,
        day_cap: 2_000_000,
        month_cap: 10_000_000,
        allow_rbf: true,
    });
    s.window.external = window;
    s
}

/// The new indices offered until none is left, and the state after them.
fn drain(window: u32, highest: Option<u32>, paid: &[u32]) -> (Vec<u32>, State) {
    let (mut s, a, paid) = (state(window), account(highest), exts(paid));
    let mut got = Vec::new();
    while let Ok(r) = s.give_out(&mut Mem::default(), &a, &paid, T) {
        assert_eq!(r.script, ext(r.index));
        assert!(got.len() < 100, "offered without end: {got:?}");
        if r.given_before {
            break;
        }
        got.push(r.index);
    }
    (got, s)
}

#[test]
fn an_empty_account_offers_0_to_19_once_each_then_the_oldest_again() {
    assert_eq!(MAX_RECEIVE_GAP, 20);
    let (got, mut s) = drain(20, None, &[]);
    assert_eq!(got, (0..20).collect::<Vec<_>>());
    assert_eq!(s.given_out, exts(&got));
    let mut store = Mem::default();
    let r = s.give_out(&mut store, &account(None), &[], T).unwrap();
    assert_eq!((r.index, r.given_before), (0, true));
    // Address 0 is paid but unconfirmed, then confirmed: 1 is the oldest unpaid.
    let r = s.give_out(&mut store, &account(None), &exts(&[0]), T);
    assert_eq!(r.map(|r| (r.index, r.given_before)), Ok((1, true)));
    // The confirmed payment to 0 moves the limit to index 20, which is new.
    let r = s.give_out(&mut store, &account(Some(0)), &exts(&[0]), T);
    assert_eq!(r.map(|r| (r.index, r.given_before)), Ok((20, false)));
    assert_eq!(store.0.len(), 1, "only the new address needed a write");
}

#[test]
fn the_window_and_the_20_address_limit_both_hold() {
    // Gaps are filled first; 3 + 20 = 23 is the last.
    let (got, _) = drain(20, Some(3), &[0, 1, 3]);
    assert_eq!(got, [vec![2], (4..=23).collect()].concat());
    // A raised window never goes further.
    assert_eq!(drain(1000, Some(3), &[0, 1, 3]).0, got);
    assert_eq!(drain(21, None, &[]).0, (0..20).collect::<Vec<_>>());
    // A narrower one stops earlier.
    assert_eq!(drain(2, Some(3), &[0, 1, 3]).0, [2, 4, 5]);
    assert_eq!(drain(0, Some(3), &[0, 1, 3]).0, [2]);
    // An unconfirmed payment (to 4) skips an address and moves no limit.
    assert_eq!(drain(2, Some(3), &[0, 1, 3, 4]).0, [2, 5]);
}

#[test]
fn a_window_waiting_to_widen_counts_once_it_is_in_force() {
    let mut s = state(1);
    let mut store = Mem::default();
    s.set(&mut store, Setting::Window(Chain::External, 5), T)
        .unwrap();
    let a = account(None);
    let mut give = |now, mtp| {
        let r = s.give_out(&mut Mem::default(), &a, &[], Clocks::new(now, mtp));
        r.map(|r| (r.index, r.given_before)).unwrap()
    };
    assert_eq!(give(NOW, NOW), (0, false));
    assert_eq!(give(NOW + DAY, NOW + DAY - 1), (0, true));
    assert_eq!(give(NOW + DAY, NOW + DAY), (1, false));
}

fn approval(status: Status, reserved: u32) -> ApprovalRecord {
    ApprovalRecord {
        txid: [reserved as u8; 32],
        confirmed_at: NOW,
        debit: 0,
        paid: Vec::new(),
        reserved: vec![ext(reserved)],
        inputs: Vec::new(),
        status,
        hold: None,
        release_at: NOW,
        intended: None,
    }
}

#[test]
fn an_address_reserved_by_a_counted_approval_is_not_offered() {
    let mut s = state(6);
    s.approvals = vec![
        approval(Status::Held, 0),
        approval(Status::Released, 1),
        approval(Status::Mined, 2),
        approval(Status::Voided, 3),
        approval(Status::Cancelled, 4),
        approval(Status::OnChain, 5),
    ];
    let a = account(None);
    for want in [(3, false), (4, false), (3, true)] {
        let r = s.give_out(&mut Mem::default(), &a, &[], T).unwrap();
        assert_eq!((r.index, r.given_before), want);
    }
    // Given out, then reserved by a transfer to the owner: not offered again.
    s.approvals.push(approval(Status::Released, 3));
    let r = s.give_out(&mut Mem::default(), &a, &[], T).unwrap();
    assert_eq!((r.index, r.given_before), (4, true));
}

#[test]
fn nothing_paid_or_past_the_limit_is_offered_as_a_last_resort() {
    let a = account(None);
    let mut s = state(2);
    // Index 30 was given out while the chain reached further (before a reorg).
    s.given_out = exts(&[30, 1, 0]);
    let mut give = |paid: &[u32]| {
        s.give_out(&mut Mem::default(), &a, &exts(paid), T)
            .map(|r| (r.index, r.given_before))
    };
    assert_eq!(give(&[]), Ok((1, true)), "oldest first, not lowest");
    assert_eq!(give(&[1]), Ok((0, true)));
    assert_eq!(give(&[0, 1]), Err(Error::NoReceiveAddress));
}

#[test]
fn the_address_is_stored_before_it_is_returned() {
    let mut s = state(20);
    let before = s.clone();
    let r = s.give_out(&mut Broken, &account(None), &[], T);
    assert_eq!(r, Err(Error::Store("disk full")));
    assert_eq!(s, before);
    let mut store = Mem::default();
    s.give_out(&mut store, &account(None), &[], T).unwrap();
    assert_eq!(store.0.len(), 1);
    assert_eq!(store.0[0].given_out, exts(&[0]));
    assert_eq!(s, store.0[0]);
}
