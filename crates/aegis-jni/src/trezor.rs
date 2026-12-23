//! One operation on a Trezor connected by USB (phone-verifier.md §3.4), as the
//! app drives it. `aegis-trezor` decides what is sent and what is accepted;
//! this module only names the device models the app supports, turns the
//! session's events into JSON and keeps the enrolled account until the owner
//! has unlocked the phone to store it.
//!
//! Every call answers with one step:
//!
//! ```json
//! {"result": "ok", "send": ["hex of one packet", …], "limited": true, "events": [{"type": "…"}, …]}
//! ```
//!
//! The app writes `send` in order, then acts on `events` in order. `limited`
//! says whether the device must answer without the owner: from the moment it
//! becomes true the app runs a clock, and calls [`Trezor::disconnected`] when
//! it runs out. While it is false the owner may take any time. A call that the
//! session cannot take answers `{"result": "error", "error": …}` and changes
//! nothing.

use aegis_check::address::{grouped, Network};
use aegis_check::backup::path_text;
use aegis_check::bip32::Enrollment;
use aegis_check::rules::ScriptKind;
use aegis_check::signed::SignedFinding;
use aegis_qr::account::base58check_encode;
use aegis_trezor::{
    After, BadAccount, ButtonRequest, Device, DeviceRefusal, End, Event, Failure, FailureKind, Misuse, Model, Packet, Reason, Session,
    Step,
};
use serde_json::{json, Value};

use crate::app::{parse_descriptor, App, Sink};
use crate::codec::{hex, network_name, ChainInput};
use crate::describe;

/// The models the app accepts. The library speaks to more, but each is listed
/// here only once it is ready to be tried on a real device (roadmap §2).
const SUPPORTED: [Model; 1] = [Model::Safe3];

const H: u32 = 0x8000_0000;

/// One session, and what it leaves behind.
#[derive(Default)]
pub struct Trezor {
    session: Option<Session>,
    network: Option<Network>,
    /// The device owes an answer that needs no owner.
    limited: bool,
    model: Option<Model>,
    /// Waiting for the device to say who it is.
    greeting: bool,
    /// The account the owner confirmed on both screens, until it is stored.
    enrolled: Option<Enrollment>,
}

impl Trezor {
    pub fn new() -> Trezor {
        Trezor::default()
    }

    /// Read account number `account` (0 for the first) and compare its first
    /// receive address on both screens. `kind` is `p2wpkh` or `p2tr`.
    pub fn enroll(&mut self, network: Network, kind: &str, account: u32) -> Value {
        if self.session.is_some() {
            return error("This Trezor session was already used.");
        }
        let kind = match kind {
            "p2wpkh" => ScriptKind::P2wpkh,
            "p2tr" => ScriptKind::P2tr,
            _ => return error("Only P2WPKH and P2TR accounts are supported."),
        };
        match Session::enroll(network, kind, account) {
            Ok((s, send)) => self.start(s, send, network),
            Err(BadAccount::Kind) => error("This account type is not supported."),
            Err(BadAccount::Path | BadAccount::Index) => error("The account number is too high."),
        }
    }

    /// Have the Trezor sign the payment `txid`, which the owner confirmed and
    /// the phone released. Nothing about the payment is sent before the
    /// device has proved to hold the enrolled account. A payment that no
    /// longer passes its checks gives the answer of [`App::redisplay`].
    pub fn sign<S: Sink>(&mut self, app: &mut App, sink: &mut S, txid: &str, chain: &ChainInput, now: u64) -> Value {
        if self.session.is_some() {
            return error("This Trezor session was already used.");
        }
        let Some(network) = app.enroll.as_ref().map(|e| e.network) else {
            return error("Enroll an account first.");
        };
        match app.trezor_plan(sink, txid, chain, now) {
            Ok(plan) => {
                let (s, send) = Session::sign(plan);
                self.start(s, send, network)
            }
            Err(v) => v,
        }
    }

    fn start(&mut self, s: Session, send: Vec<Packet>, network: Network) -> Value {
        self.session = Some(s);
        self.network = Some(network);
        (self.limited, self.greeting) = (true, true);
        self.answer(Step { send, events: vec![] })
    }

    /// One packet from the device.
    pub fn receive(&mut self, packet: &[u8]) -> Value {
        self.call(|s| s.receive(packet))
    }

    /// The address of the `compare` event is on the phone's screen now.
    pub fn address_on_screen(&mut self) -> Value {
        self.call(Session::address_on_screen)
    }

    /// The owner's answer to the `ask` event.
    pub fn screens_matched(&mut self, yes: bool) -> Value {
        self.call(|s| s.screens_matched(yes))
    }

    pub fn cancel(&mut self) -> Value {
        self.call(Session::cancel)
    }

    /// The cable is unplugged, the connection failed, or a clock ran out.
    pub fn disconnected(&mut self) -> Value {
        self.call(|s| {
            s.disconnected().map(|e| Step {
                send: vec![],
                events: vec![Event::Ended(e)],
            })
        })
    }

    /// Store the account the owner has just confirmed on both screens. It
    /// comes from the finished session, so nothing the app passes can stand in
    /// for the comparison. The write needs the owner's authentication (§4.2);
    /// after a failed one this can be called again.
    pub fn save<S: Sink>(&mut self, app: &mut App, sink: &mut S, now: u64) -> Value {
        let (Some(e), Some(n)) = (&self.enrolled, self.network) else {
            return error("No account was confirmed on the Trezor.");
        };
        let Some(d) = descriptor(e).filter(|d| parse_descriptor(d, n).as_ref() == Ok(e)) else {
            return error("The account cannot be written as a descriptor.");
        };
        let r = app.enroll(sink, &d, n, now);
        if r["result"] == "ok" {
            self.enrolled = None;
        }
        r
    }

    fn call(&mut self, f: impl FnOnce(&mut Session) -> Result<Step, Misuse>) -> Value {
        let Some(s) = &mut self.session else {
            return error("No Trezor session.");
        };
        match f(s) {
            Ok(step) => self.answer(step),
            Err(Misuse::Over) => error("The Trezor session has ended."),
            Err(Misuse::NotNow) => error("The Trezor is not waiting for this."),
        }
    }

    fn answer(&mut self, step: Step) -> Value {
        // Refused before anything but the greeting was sent, so nothing is
        // open on the device and there is nothing to cancel.
        if let Some(Event::Connected(d)) = step.events.first() {
            if !SUPPORTED.contains(&d.model) {
                if let Some(s) = &mut self.session {
                    let _ = s.disconnected();
                }
                (self.limited, self.greeting) = (false, false);
                let message = format!("This is a {}. This version works only with a Trezor Safe 3.", model(d.model));
                return done(vec![], false, vec![ended("unsupported", message, After::Nothing)]);
            }
        }
        let mut events = vec![];
        for e in step.events {
            match &e {
                Event::Connected(_) => (self.limited, self.greeting) = (false, false),
                Event::WaitingForDevice => (self.limited, self.greeting) = (true, true),
                Event::Stopping(_) => self.limited = true,
                Event::Enrolled(_)
                | Event::AddressMatched
                | Event::Signed(_)
                | Event::BackupMatches
                | Event::Ended(_) => self.limited = false,
                Event::LookAtDevice(_)
                | Event::PinNeeded
                | Event::PassphraseOnDevice
                | Event::ReadyToCompare { .. }
                | Event::AskOwner => {}
            }
            events.push(self.event(e));
        }
        done(step.send, self.limited, events)
    }

    fn event(&mut self, e: Event) -> Value {
        if let Event::Connected(d) = &e {
            self.model = Some(d.model);
        }
        match e {
            Event::Connected(Device { model: m, firmware: f, passphrase }) => json!({
                "type": "connected",
                "model": model(m),
                "firmware": format!("{}.{}.{}", f.0, f.1, f.2),
                // Null is unknown, never "no passphrase".
                "passphrase": passphrase,
            }),
            Event::WaitingForDevice => json!({"type": "waiting"}),
            // Brief §5: words may depend on these two codes only.
            Event::LookAtDevice(b) => json!({
                "type": "look",
                "what": match b.code { Some(10) => "address", Some(20) => "pin", _ => "screen" },
                "pages": pages(self.model, &b),
            }),
            // Only the Model One asks, and `SUPPORTED` leaves it out.
            Event::PinNeeded => json!({"type": "pin"}),
            Event::PassphraseOnDevice => json!({"type": "passphrase"}),
            Event::ReadyToCompare { address, grouped: g } => json!({
                "type": "compare",
                "address_grouped": grouped(&address),
                "device_groups": g,
            }),
            Event::AskOwner => json!({"type": "ask"}),
            Event::Enrolled(e) => {
                let v = json!({
                    "type": "enrolled",
                    "kind": if e.kind == ScriptKind::P2tr { "p2tr" } else { "p2wpkh" },
                    "network": self.network.map(network_name),
                    "path": path_text(&e.account_path),
                    "fingerprint": hex(&e.fingerprint),
                });
                self.enrolled = Some(e);
                v
            }
            Event::AddressMatched => json!({"type": "address_matched"}),
            Event::Signed(tx) => json!({"type": "signed", "tx": hex(&tx)}),
            Event::BackupMatches => json!({"type": "backup_matches"}),
            Event::Stopping(e) => json!({"type": "stopping", "message": self.reason(&e)}),
            Event::Ended(e) => {
                let message = self.reason(&e);
                ended(reason_name(&e.reason), message, e.after)
            }
        }
    }

    fn reason(&self, e: &End) -> String {
        match &e.reason {
            Reason::Disconnected if self.greeting => {
                "The Trezor did not answer. If it shows a countdown, let it finish, then try again. If not, unplug it, connect it again and enter its PIN on the Trezor.".into()
            }
            r => reason(r),
        }
    }
}

fn error(e: &str) -> Value {
    json!({"result": "error", "error": e})
}

fn done(send: Vec<Packet>, limited: bool, events: Vec<Value>) -> Value {
    let send: Vec<String> = send.iter().map(|p| hex(p.as_bytes())).collect();
    json!({"result": "ok", "send": send, "limited": limited, "events": events})
}

fn ended(why: &str, message: String, after: After) -> Value {
    json!({
        "type": "ended",
        "reason": why,
        "message": message,
        // Must never be shown as "not signed" (§3.4).
        "signature_may_exist": after == After::SignatureMayExist,
    })
}

/// The account as an output descriptor, the form the app stores (§4.1).
fn descriptor(e: &Enrollment) -> Option<String> {
    let name = match e.kind {
        ScriptKind::P2wpkh => "wpkh",
        ScriptKind::P2tr => "tr",
        _ => return None,
    };
    let x = &e.xpub;
    let key = [
        &x.version[..],
        &[x.depth],
        &x.parent_fingerprint,
        &x.child_number.to_be_bytes(),
        &x.chain_code,
        &x.key,
    ]
    .concat();
    let path: String = e.account_path.iter().map(|s| format!("/{}h", s & !H)).collect();
    Some(format!("{name}([{}{path}]{}/<0;1>/*)", hex(&e.fingerprint), base58check_encode(&key)))
}

fn repeated(f: &[SignedFinding]) -> Option<&SignedFinding> {
    f.iter().find(|f| matches!(f, SignedFinding::RepeatedNonce(_)))
}

/// How many pages an address takes on a Safe 3, if it says more than one. On a
/// Safe 5 the same number counts another screen (brief §6). Only a hint.
fn pages(m: Option<Model>, b: &ButtonRequest) -> Option<u32> {
    b.pages.filter(|n| m == Some(Model::Safe3) && b.code == Some(10) && *n > 1)
}

fn model(m: Model) -> &'static str {
    match m {
        Model::One => "Trezor Model One",
        Model::T => "Trezor Model T",
        Model::Safe3 => "Trezor Safe 3",
        Model::Safe5 => "Trezor Safe 5",
    }
}

/// The endings a screen treats differently; the rest are `failed`.
fn reason_name(r: &Reason) -> &'static str {
    match r {
        Reason::Cancelled => "cancelled",
        Reason::Disconnected => "disconnected",
        Reason::ScreensDiffer | Reason::AddressMismatch => "address_differs",
        Reason::AccountChanged => "wrong_wallet",
        // The signer itself is unsafe, so the app must not advise another
        // payment from it (§5.4 step 6).
        Reason::BadTransaction(f) if repeated(f).is_some() => "repeated_nonce",
        Reason::BadTransaction(_) => "bad_transaction",
        Reason::Device(Failure { kind: FailureKind::Cancelled, .. }) => "declined",
        _ => "failed",
    }
}

/// What the owner reads when a session ends early.
fn reason(r: &Reason) -> String {
    let s = match r {
        Reason::Cancelled => "Cancelled.",
        Reason::Disconnected => "The connection to the Trezor was lost.",
        Reason::ScreensDiffer => "You did not confirm that both screens show the same address.",
        Reason::AddressMismatch => "The Trezor gave another address than the one this phone worked out from its key.",
        Reason::AccountChanged => "This is not the enrolled wallet. It is another Trezor, another seed or another passphrase.",
        Reason::BadAccountKey => "The Trezor's account key contradicts itself.",
        Reason::Device(f) => return failure(f),
        Reason::BackupNotConfirmed(_) => "The backup does not match, or the Trezor could not check it. Read its screen.",
        Reason::AskedForWords => {
            "The Trezor asked for recovery words on the phone. Never type them on a phone or a computer."
        }
        Reason::NoFeatures => {
            "The Trezor did not say what it is. Unplug it, connect it again and enter its PIN on the Trezor, then try again."
        },
        Reason::TooManyPrompts => "The Trezor kept asking for the same thing.",
        Reason::PinRequest => "The Trezor asked for its PIN on the phone. Enter it only on the Trezor.",
        Reason::PassphraseOnHost => {
            "This wallet uses a passphrase that the Trezor cannot take on its own screen. Aegis never takes one on the phone."
        }
        Reason::Refused(d) => return refused(d),
        Reason::Backup(_) => "The Trezor is not ready for a backup check.",
        Reason::Request(_) => "The Trezor asked for something outside the approved payment.",
        Reason::BadTransaction(f) if repeated(f).is_some() => {
            return format!("{} Do not broadcast the transaction.", repeated(f).map(describe::signed).unwrap_or_default());
        }
        Reason::BadTransaction(_) => {
            "The transaction the Trezor returned is not the approved payment. Do not broadcast it."
        }
        Reason::Packet(_) | Reason::Body(..) | Reason::Unexpected(_) => {
            return format!("The Trezor sent something Aegis does not understand ({r:?}).")
        }
    };
    s.into()
}

fn failure(f: &Failure) -> String {
    let s = match f.kind {
        FailureKind::Cancelled => "Declined on the Trezor.",
        FailureKind::PinCancelled => "PIN entry was cancelled on the Trezor.",
        FailureKind::WrongPin => "The PIN was wrong.",
        FailureKind::NotSetUp => "This Trezor has no wallet yet. Set it up first.",
        FailureKind::Busy => "The Trezor is busy. Finish or close what its screen shows, then try again.",
        FailureKind::General if f.text.is_empty() => "The Trezor could not do this.",
        // The device's own words, which the library has cleaned and cut short.
        FailureKind::General => return format!("The Trezor could not do this. It says: {}", f.text),
    };
    s.into()
}

fn refused(d: &DeviceRefusal) -> String {
    let s = match d {
        DeviceRefusal::UnknownModel => "This Trezor model is not supported.",
        DeviceRefusal::Bootloader => {
            "The Trezor is in bootloader mode. Unplug it, connect it again and enter its PIN on the Trezor."
        }
        DeviceRefusal::NotSetUp => "This Trezor has no wallet yet. Set it up first.",
        DeviceRefusal::FirmwareTooOld(m, f) => {
            let o = m.oldest_firmware();
            return format!(
                "The Trezor's firmware {}.{}.{} is too old. Update it to {}.{}.{} or later.",
                f.0, f.1, f.2, o.0, o.1, o.2
            );
        }
        DeviceRefusal::NoBackupCheck => "This model cannot check a backup without the phone seeing the words.",
        DeviceRefusal::Changed => "Another Trezor answered part-way.",
    };
    s.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeated_nonce_is_not_called_a_changed_payment() {
        use SignedFinding::{HighS, RepeatedNonce};
        for f in [vec![RepeatedNonce(0)], vec![HighS(1), RepeatedNonce(0)]] {
            let r = Reason::BadTransaction(f);
            assert_eq!(reason_name(&r), "repeated_nonce");
            assert!(reason(&r).starts_with("Input 0 repeats a signature nonce. Stop using this signer"));
        }
        assert_eq!(reason_name(&Reason::BadTransaction(vec![HighS(1)])), "bad_transaction");
    }

    #[test]
    fn only_a_safe_3_counts_pages() {
        let b = |code, pages| ButtonRequest { code: Some(code), pages, screen: String::new() };
        assert_eq!(pages(Some(Model::Safe3), &b(10, Some(2))), Some(2));
        for n in [None, Some(0), Some(1)] {
            assert_eq!(pages(Some(Model::Safe3), &b(10, n)), None);
        }
        assert_eq!(pages(Some(Model::Safe3), &b(20, Some(2))), None);
        assert_eq!(pages(Some(Model::Safe5), &b(10, Some(2))), None);
    }
}
