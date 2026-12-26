//! One session with a device: an explicit state machine with a closed list of
//! accepted messages. Each stage names the one message that can answer it;
//! prompts and Failure are the only others.

use aegis_check::address::{address, Network};
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::{Chain, ScriptKind};
use aegis_check::signed::SignedFinding;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::device::{BackupRefusal, Device, DeviceRefusal, Features, Model};
use crate::message::{self, Failure, Pin};
use crate::packet::{announced, Assembler, Message, Packet, PacketError, PACKET_LEN};
use crate::plan::{Answer, Plan, RequestError, Signing};
use crate::wire::BodyError;

/// Packets dropped while waiting for Features (§5).
const MAX_STALE_PACKETS: u32 = 2_048;
/// Further Features dropped after the one that was used, until any other
/// message arrives (§5).
const MAX_LATE_FEATURES: u32 = 4;
/// Messages dropped after Cancel (§5).
const MAX_AFTER_CANCEL: u32 = 16;
/// Prompts in one exchange (§5), and ButtonRequests in the backup check (§8).
const MAX_BUTTONS: u32 = 200;
const MAX_BACKUP_BUTTONS: u32 = 1_000;
const MAX_PINS: u32 = 10;
const MAX_PASSPHRASES: u32 = 10;

const H: u32 = 0x8000_0000;

/// What a call asks of the caller: write `send` to the device in order, then
/// act on `events` in order.
#[derive(Debug, Default)]
#[must_use]
pub struct Step {
    pub send: Vec<Packet>,
    pub events: Vec<Event>,
}

impl Step {
    fn send(send: Vec<Packet>) -> Step {
        Step {
            send,
            events: Vec::new(),
        }
    }

    fn event(e: Event) -> Step {
        Step::default().and(e)
    }

    fn and(mut self, e: Event) -> Step {
        self.events.push(e);
        self
    }
}

/// The device wants the owner to look at it. Its own words, for display only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ButtonRequest {
    pub code: Option<u32>,
    /// Only a hint, and only on a Safe 3: over 1, an address takes this many
    /// pages. A Safe 5 also counts its confirmation screen (§6).
    pub pages: Option<u32>,
    /// The screen's name, cleaned and cut short.
    pub screen: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A supported device answered. It can come a second time in a session,
    /// once the device is unlocked and says whether it uses a passphrase.
    Connected(Device),
    /// The device was asked who it is once more, now that it is unlocked. Set
    /// the same time limit as on the first [`Event::Connected`]: it answers
    /// without the owner, and [`Event::Connected`] comes again.
    WaitingForDevice,
    /// Tell the owner to look at the device. Already acknowledged; there is
    /// no time limit on the owner.
    LookAtDevice(ButtonRequest),
    /// Show a blank 3 × 3 grid and call [`Session::enter_pin`] (Model One).
    PinNeeded,
    /// The owner is asked for the passphrase on the device.
    PassphraseOnDevice,
    /// Show this address, which the phone derived itself, and tell the owner
    /// to compare it with the device's screen. Once it is on the phone's
    /// screen, call [`Session::address_on_screen`], and keep it there until
    /// the session ends. `grouped` says whether the device shows it in groups
    /// of four; if not, say so.
    ReadyToCompare { address: String, grouped: bool },
    /// The device's reply matched too. That is not the owner's answer: ask
    /// whether the two screens matched and call [`Session::screens_matched`].
    AskOwner,
    /// Final: the owner confirmed the comparison. Store this account.
    Enrolled(Enrollment),
    /// Final: the owner confirmed the comparison of a later receive address.
    AddressMatched,
    /// Final: the signed transaction, which passed every §5.4 check.
    Signed(Vec<u8>),
    /// Final: the device says the written backup matches its seed. A
    /// passphrase is not part of that check.
    BackupMatches,
    /// The session is over for the reason given, and the device was told to
    /// cancel. Keep reading packets until [`Event::Ended`], with a time limit.
    Stopping(End),
    /// Final: the session ended early.
    Ended(End),
}

/// Why a session ended early, and what that leaves behind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct End {
    pub reason: Reason,
    pub after: After,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    /// Nothing was signed or left open.
    Nothing,
    /// SignTx was sent, so a signature may exist. Never say "not signed".
    SignatureMayExist,
    /// There is no result, and the check may still be open on the device. The
    /// owner should finish or cancel it there; unplugging does not end it.
    BackupCheckMayBeOpen,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The app called [`Session::cancel`].
    Cancelled,
    /// The app called [`Session::disconnected`]: unplugged, or out of time.
    Disconnected,
    /// The owner said the two screens did not match.
    ScreensDiffer,
    /// The device answered with a Failure.
    Device(Failure),
    /// The backup does not match, or the device could not check it. It does
    /// not say which; the owner should read its screen.
    BackupNotConfirmed(Failure),
    /// A packet that is not Codec v1.
    Packet(PacketError),
    /// A malformed message of this type.
    Body(u16, BodyError),
    /// A message of this type that this stage does not accept.
    Unexpected(u16),
    /// The device asked the phone for a recovery word. Tell the owner never to
    /// type one on the phone.
    AskedForWords,
    /// Too many packets before Features.
    NoFeatures,
    /// Too many prompts in one exchange.
    TooManyPrompts,
    /// A PIN request other than for the current PIN, or from a model that
    /// takes its PIN on the device.
    PinRequest,
    /// The wallet uses a passphrase and the device cannot take it itself.
    PassphraseOnHost,
    Refused(DeviceRefusal),
    Backup(BackupRefusal),
    /// The account key's two forms disagree, or it is not at the account path.
    BadAccountKey,
    /// Not the enrolled account: another device, seed or passphrase.
    AccountChanged,
    /// The device's address is not the one the phone derived.
    AddressMismatch,
    /// A request outside the approved payment, or an unfinished result.
    Request(RequestError),
    /// The returned transaction failed the §5.4 checks.
    BadTransaction(Vec<SignedFinding>),
}

/// Why no session can start for an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadAccount {
    /// Only P2WPKH (BIP 84) and P2TR key path (BIP 86) are supported.
    Kind,
    /// The path is not the standard one for this kind and network, or the key
    /// is not at that path.
    Path,
    /// An index the account cannot derive, such as a hardened one.
    Index,
}

/// A call the session cannot take now. It changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Misuse {
    /// The session has ended.
    Over,
    /// The session is not waiting for this call.
    NotNow,
}

enum Op {
    Enroll,
    CheckAddress,
    Sign(Box<Signing>),
    CheckBackup,
}

enum Stage {
    /// Initialize was sent. `first` is false when Features is read again.
    /// `repeated` is true once a Failure made this wait send it again.
    Features {
        first: bool,
        dropped: u32,
        repeated: bool,
    },
    AccountKey,
    /// The address request that shows nothing.
    Silent,
    /// Waiting for the app to put the address on the phone's screen.
    Compare,
    Shown,
    /// Waiting for the owner's own comparison.
    Owner,
    Signing,
    Backup,
    /// Cancel was sent; `seen` messages were dropped since.
    Draining {
        end: End,
        seen: u32,
    },
    Over,
}

/// From a host request to its final answer.
#[derive(Default)]
struct Exchange {
    buttons: u32,
    pins: u32,
    passphrases: u32,
    /// The device waits for the PIN the app has not given yet.
    pin_wanted: bool,
}

/// The account to read, and the account read.
struct Target {
    network: Network,
    kind: ScriptKind,
    path: Vec<u32>,
    index: u32,
    account: Option<Enrollment>,
}

/// One operation on one device. Start it with one of the constructors, write
/// the packets it returns, then pass every packet read to [`Session::receive`].
pub struct Session {
    op: Op,
    target: Target,
    stage: Stage,
    exchange: Option<Exchange>,
    assembler: Assembler,
    device: Option<Device>,
    takes_passphrase: bool,
    /// How many more Features may be dropped. Zero once any other message has
    /// arrived after the one that was used.
    late_features: u32,
}

fn standard_path(network: Network, kind: ScriptKind, account: u32) -> Result<Vec<u32>, BadAccount> {
    let purpose = match kind {
        ScriptKind::P2wpkh => 84,
        ScriptKind::P2tr => 86,
        _ => return Err(BadAccount::Kind),
    };
    if account >= H {
        return Err(BadAccount::Path);
    }
    let coin = u32::from(network != Network::Mainnet);
    Ok(alloc::vec![purpose + H, coin + H, account + H])
}

/// Whether an enrolled account is at the standard path for `network`.
pub(crate) fn supported(e: &Enrollment, network: Network) -> Result<(), BadAccount> {
    let number = match e.account_path[..] {
        [_, _, n] => n.checked_sub(H).ok_or(BadAccount::Path)?,
        _ => return Err(BadAccount::Path),
    };
    let path = standard_path(network, e.kind, number)?;
    if path != e.account_path || !at_path(&e.xpub, &path) {
        return Err(BadAccount::Path);
    }
    Ok(())
}

fn at_path(x: &Xpub, path: &[u32]) -> bool {
    usize::from(x.depth) == path.len() && path.last() == Some(&x.child_number)
}

/// The same key at the same place. The version bytes are left out: an account
/// enrolled another way may carry its script type there.
fn same_key(a: &Xpub, b: &Xpub) -> bool {
    a.key == b.key
        && a.chain_code == b.chain_code
        && a.depth == b.depth
        && a.child_number == b.child_number
        && a.parent_fingerprint == b.parent_fingerprint
}

/// The address the phone derives itself, and its path.
fn receive_address(e: &Enrollment, n: Network, index: u32) -> Option<(String, Vec<u32>)> {
    let k = e.derive(Chain::External, index).ok()?;
    Some((address(n, &k.script)?, k.origin.path))
}

impl Session {
    fn start(op: Op, target: Target) -> (Session, Vec<Packet>) {
        let s = Session {
            op,
            target,
            stage: Stage::Features {
                first: true,
                dropped: 0,
                repeated: false,
            },
            exchange: None,
            assembler: Assembler::default(),
            device: None,
            takes_passphrase: false,
            late_features: 0,
        };
        (s, message::initialize())
    }

    /// Enroll account number `account` (0 for the first) of this kind: read its
    /// key, then compare receive address 0 on both screens.
    pub fn enroll(
        network: Network,
        kind: ScriptKind,
        account: u32,
    ) -> Result<(Session, Vec<Packet>), BadAccount> {
        let target = Target {
            network,
            kind,
            path: standard_path(network, kind, account)?,
            index: 0,
            account: None,
        };
        Ok(Session::start(Op::Enroll, target))
    }

    fn enrolled(e: &Enrollment, network: Network, index: u32) -> Result<Target, BadAccount> {
        supported(e, network)?;
        Ok(Target {
            network,
            kind: e.kind,
            path: e.account_path.clone(),
            index,
            account: Some(e.clone()),
        })
    }

    /// Compare receive address `index` of an enrolled account on both screens.
    pub fn check_address(
        account: &Enrollment,
        network: Network,
        index: u32,
    ) -> Result<(Session, Vec<Packet>), BadAccount> {
        let target = Session::enrolled(account, network, index)?;
        receive_address(account, network, index).ok_or(BadAccount::Index)?;
        Ok(Session::start(Op::CheckAddress, target))
    }

    /// Sign a planned payment.
    pub fn sign(plan: Plan) -> (Session, Vec<Packet>) {
        let target = Target {
            network: plan.network,
            kind: plan.account.kind,
            path: plan.account.account_path.clone(),
            index: 0,
            account: Some(plan.account.clone()),
        };
        Session::start(Op::Sign(Box::new(Signing::new(plan))), target)
    }

    /// Have the device check the owner's written backup against its seed. The
    /// owner enters the words on the device, never on the phone.
    pub fn check_backup(
        account: &Enrollment,
        network: Network,
    ) -> Result<(Session, Vec<Packet>), BadAccount> {
        let target = Session::enrolled(account, network, 0)?;
        Ok(Session::start(Op::CheckBackup, target))
    }

    // ------------------------------------------------------------ The app's calls

    /// The next packet from the device.
    pub fn receive(&mut self, packet: &[u8]) -> Result<Step, Misuse> {
        if matches!(self.stage, Stage::Over) {
            return Err(Misuse::Over);
        }
        let Ok(p) = <&[u8; PACKET_LEN]>::try_from(packet) else {
            return Ok(self.end(Reason::Packet(PacketError::Size)));
        };
        if matches!(self.stage, Stage::Features { .. }) {
            if self.assembler.begun() != Some(message::FEATURES) {
                if announced(p) != Some(message::FEATURES) {
                    return Ok(self.before_features(p));
                }
                // Features ends whatever was half read.
                self.assembler = Assembler::default();
            }
        } else if self.assembler.idle() && !self.listening() && !self.late_features(p) {
            // Nothing was asked. Refuse now rather than let the message
            // complete once something has been.
            let kind = announced(p);
            if let Err(e) = self.assembler.push(p) {
                return Ok(self.end(Reason::Packet(e)));
            }
            return Ok(self.stop(match kind {
                // The owner must read that no word goes on the phone (§8).
                Some(message::WORD_REQUEST) => Reason::AskedForWords,
                k => Reason::Unexpected(k.unwrap_or_default()),
            }));
        }
        Ok(match self.assembler.push(p) {
            Err(e) => self.end(Reason::Packet(e)),
            Ok(None) => Step::default(),
            Ok(Some(m)) => self.message(&m),
        })
    }

    /// A packet other than Features while waiting for it (§5). An earlier
    /// session may have left it behind, so it is dropped, whatever it is. Only
    /// a whole Failure means something: a device whose owner was entering
    /// words in a backup check answers Initialize with one and sends no
    /// Features until it is asked again. It may also be a late answer to the
    /// earlier session, and then two Features follow.
    fn before_features(&mut self, p: &[u8; PACKET_LEN]) -> Step {
        let Stage::Features {
            dropped, repeated, ..
        } = &mut self.stage
        else {
            return Step::default();
        };
        *dropped += 1;
        if *dropped > MAX_STALE_PACKETS {
            return self.end(Reason::NoFeatures);
        }
        let kind = announced(p);
        if kind.is_some() {
            // A new message, so one that was half read never ends.
            self.assembler = Assembler::default();
        }
        if kind != Some(message::FAILURE) && self.assembler.idle() {
            return Step::default();
        }
        // A broken packet or body here is one more thing to drop.
        let Ok(Some(m)) = self.assembler.push(p) else {
            return Step::default();
        };
        match message::failure(&m.body) {
            Ok(f) if f.code == Some(message::BACKUP_UNDER_WAY) => self.end(Reason::Device(f)),
            Ok(_) if !*repeated => {
                *repeated = true;
                Step::send(message::initialize())
            }
            _ => Step::default(),
        }
    }

    /// The PIN positions the owner tapped, after [`Event::PinNeeded`].
    pub fn enter_pin(&mut self, pin: Pin) -> Result<Step, Misuse> {
        self.open()?;
        match &mut self.exchange {
            Some(x) if x.pin_wanted => x.pin_wanted = false,
            _ => return Err(Misuse::NotNow),
        }
        Ok(Step::send(message::pin_ack(&pin)))
    }

    /// The address of [`Event::ReadyToCompare`] is on the phone's screen now.
    pub fn address_on_screen(&mut self) -> Result<Step, Misuse> {
        self.open()?;
        if !matches!(self.stage, Stage::Compare) {
            return Err(Misuse::NotNow);
        }
        Ok(self.ask_address(true))
    }

    /// The owner's answer to [`Event::AskOwner`].
    pub fn screens_matched(&mut self, yes: bool) -> Result<Step, Misuse> {
        self.open()?;
        if !matches!(self.stage, Stage::Owner) {
            return Err(Misuse::NotNow);
        }
        if !yes {
            return Ok(self.end(Reason::ScreensDiffer));
        }
        self.stage = Stage::Over;
        Ok(Step::event(match (&self.op, self.target.account.take()) {
            (Op::Enroll, Some(e)) => Event::Enrolled(e),
            _ => Event::AddressMatched,
        }))
    }

    /// Stop on the phone's side. While the device is working on something this
    /// sends Cancel and ends with [`Event::Ended`] once the device has answered.
    pub fn cancel(&mut self) -> Result<Step, Misuse> {
        self.open()?;
        if matches!(self.stage, Stage::Draining { .. }) {
            return Err(Misuse::NotNow);
        }
        Ok(self.stop(Reason::Cancelled))
    }

    /// The connection is gone, or the app's time limit ran out. Close it.
    pub fn disconnected(&mut self) -> Result<End, Misuse> {
        self.open()?;
        Ok(self.close(Reason::Disconnected))
    }

    fn open(&self) -> Result<(), Misuse> {
        match self.stage {
            Stage::Over => Err(Misuse::Over),
            _ => Ok(()),
        }
    }

    // ------------------------------------------------------------ Endings

    /// What an early end at this point leaves behind.
    fn after(&self) -> After {
        match self.stage {
            Stage::Signing => After::SignatureMayExist,
            Stage::Backup => After::BackupCheckMayBeOpen,
            _ => After::Nothing,
        }
    }

    /// End now. After a Cancel, the reason that led to it stands.
    fn close(&mut self, reason: Reason) -> End {
        let after = self.after();
        self.exchange = None;
        match core::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Draining { end, .. } => end,
            _ => End { reason, after },
        }
    }

    fn end(&mut self, reason: Reason) -> Step {
        Step::event(Event::Ended(self.close(reason)))
    }

    /// End, first cancelling whatever the device is still working on.
    fn stop(&mut self, reason: Reason) -> Step {
        if self.exchange.take().is_none() {
            return self.end(reason);
        }
        let end = End {
            reason,
            after: self.after(),
        };
        self.stage = Stage::Draining {
            end: end.clone(),
            seen: 0,
        };
        Step::send(message::cancel()).and(Event::Stopping(end))
    }

    // ------------------------------------------------------------ Requests

    fn ask(&mut self, stage: Stage, send: Vec<Packet>) -> Step {
        self.stage = stage;
        self.exchange = Some(Exchange::default());
        Step::send(send)
    }

    fn initialize_again(&mut self) -> Step {
        self.stage = Stage::Features {
            first: false,
            dropped: 0,
            repeated: false,
        };
        Step::send(message::initialize()).and(Event::WaitingForDevice)
    }

    fn ask_account_key(&mut self) -> Step {
        let t = &self.target;
        let send = message::get_public_key(t.network, t.kind, &t.path);
        self.ask(Stage::AccountKey, send)
    }

    fn derived(&self) -> Option<(String, Vec<u32>)> {
        let t = &self.target;
        receive_address(t.account.as_ref()?, t.network, t.index)
    }

    fn ask_address(&mut self, show: bool) -> Step {
        let Some((_, path)) = self.derived() else {
            return self.stop(Reason::BadAccountKey);
        };
        let send = message::get_address(self.target.network, self.target.kind, &path, show);
        self.ask(if show { Stage::Shown } else { Stage::Silent }, send)
    }

    // ------------------------------------------------------------ Messages

    /// Whether the device may speak now.
    fn listening(&self) -> bool {
        matches!(self.stage, Stage::Draining { .. })
            || self.exchange.as_ref().is_some_and(|x| !x.pin_wanted)
    }

    /// Whether `p` begins a further Features that is dropped (§5). It can come
    /// while nothing is asked: after Features was read again for the
    /// passphrase setting, the session waits for the owner.
    fn late_features(&self, p: &[u8; PACKET_LEN]) -> bool {
        self.late_features > 0 && announced(p) == Some(message::FEATURES)
    }

    /// The one message type that answers the current request for good.
    /// TxRequest is not here: only its type 3 ends the exchange.
    fn final_answer(&self) -> Option<u16> {
        match self.stage {
            Stage::AccountKey => Some(message::PUBLIC_KEY),
            Stage::Silent | Stage::Shown => Some(message::ADDRESS),
            Stage::Backup => Some(message::SUCCESS),
            _ => None,
        }
    }

    fn message(&mut self, m: &Message) -> Step {
        if let Stage::Draining { seen, .. } = &mut self.stage {
            *seen += 1;
            if m.kind == message::FAILURE || *seen >= MAX_AFTER_CANCEL {
                return self.end(Reason::Cancelled);
            }
            return Step::default();
        }
        if m.kind == message::FEATURES && self.late_features > 0 {
            // The answer to another Initialize (§5). The first one was used.
            self.late_features -= 1;
            return Step::default();
        }
        self.late_features = 0;
        let done = match m.kind {
            message::FEATURES if matches!(self.stage, Stage::Features { .. }) => {
                self.features(&m.body)
            }
            message::BUTTON_REQUEST => self.button(&m.body),
            message::PIN_REQUEST => self.pin(&m.body),
            message::PASSPHRASE_REQUEST => self.passphrase(&m.body),
            message::FAILURE => {
                self.exchange = None;
                message::failure(&m.body).map(|f| self.failure(f))
            }
            message::WORD_REQUEST => Ok(self.stop(Reason::AskedForWords)),
            message::TX_REQUEST if matches!(self.stage, Stage::Signing) => self.tx_request(&m.body),
            k if self.final_answer() == Some(k) => {
                self.exchange = None;
                match self.stage {
                    Stage::AccountKey => self.account_key(&m.body),
                    Stage::Backup => self.backup_matches(&m.body),
                    _ => self.address(&m.body),
                }
            }
            k => Ok(self.stop(Reason::Unexpected(k))),
        };
        done.unwrap_or_else(|e| self.stop(Reason::Body(m.kind, e)))
    }

    fn button(&mut self, body: &[u8]) -> Result<Step, BodyError> {
        let b = message::button(body)?;
        let limit = match self.stage {
            Stage::Backup => MAX_BACKUP_BUTTONS,
            _ => MAX_BUTTONS,
        };
        Ok(if self.prompt(|x| &mut x.buttons, limit) {
            Step::send(message::button_ack()).and(Event::LookAtDevice(ButtonRequest {
                code: b.code,
                pages: b.pages,
                screen: b.screen,
            }))
        } else {
            self.stop(Reason::TooManyPrompts)
        })
    }

    /// Count one prompt. False once there are more than `limit`.
    fn prompt(&mut self, count: fn(&mut Exchange) -> &mut u32, limit: u32) -> bool {
        self.exchange.as_mut().is_some_and(|x| {
            let n = count(x);
            *n += 1;
            *n <= limit
        })
    }

    fn pin(&mut self, body: &[u8]) -> Result<Step, BodyError> {
        let kind = message::pin_kind(body)?;
        // The backup check never gets here with a Model One.
        if kind != 1 || self.device.map(|d| d.model) != Some(Model::One) {
            return Ok(self.stop(Reason::PinRequest));
        }
        if !self.prompt(|x| &mut x.pins, MAX_PINS) {
            return Ok(self.stop(Reason::TooManyPrompts));
        }
        if let Some(x) = &mut self.exchange {
            x.pin_wanted = true;
        }
        Ok(Step::event(Event::PinNeeded))
    }

    fn passphrase(&mut self, body: &[u8]) -> Result<Step, BodyError> {
        message::passphrase_request(body)?;
        Ok(if matches!(self.stage, Stage::Backup) {
            // A passphrase is no part of the backup check (§8).
            self.stop(Reason::Unexpected(message::PASSPHRASE_REQUEST))
        } else if !self.takes_passphrase {
            self.stop(Reason::PassphraseOnHost)
        } else if !self.prompt(|x| &mut x.passphrases, MAX_PASSPHRASES) {
            self.stop(Reason::TooManyPrompts)
        } else {
            Step::send(message::passphrase_on_device()).and(Event::PassphraseOnDevice)
        })
    }

    fn failure(&mut self, f: Failure) -> Step {
        if matches!(self.stage, Stage::Backup) && f.code == Some(9) {
            // The one Failure that answers the backup check, so none is open.
            // Code 4 does not: the device also sends it when something else,
            // such as locking itself, interrupts the check (§8).
            self.stage = Stage::Over;
            return Step::event(Event::Ended(End {
                reason: Reason::BackupNotConfirmed(f),
                after: After::Nothing,
            }));
        }
        self.end(Reason::Device(f))
    }

    fn features(&mut self, body: &[u8]) -> Result<Step, BodyError> {
        let first = matches!(self.stage, Stage::Features { first: true, .. });
        let f = Features::parse(body)?;
        let device = match f.device() {
            Ok(d) => d,
            Err(e) => return Ok(self.end(Reason::Refused(e))),
        };
        let before = self.device.replace(device);
        if before.is_some_and(|b| (b.model, b.firmware) != (device.model, device.firmware)) {
            return Ok(self.end(Reason::Refused(DeviceRefusal::Changed)));
        }
        self.takes_passphrase = f.takes_passphrase();
        self.late_features = MAX_LATE_FEATURES;
        let backup = matches!(self.op, Op::CheckBackup);
        if backup && device.model == Model::One {
            return Ok(self.end(Reason::Refused(DeviceRefusal::NoBackupCheck)));
        }
        let mut step = match (&self.op, first) {
            (Op::CheckAddress, true) => self.ask_address(false),
            (_, true) => self.ask_account_key(),
            (Op::CheckBackup, false) => match f.backup_ready() {
                Ok(()) => self.ask(Stage::Backup, message::check_backup()),
                Err(e) => self.end(Reason::Backup(e)),
            },
            (_, false) => self.ask_owner(),
        };
        step.events.insert(0, Event::Connected(device));
        Ok(step)
    }

    fn account_key(&mut self, body: &[u8]) -> Result<Step, BodyError> {
        let k = message::public_key(self.target.network, body)?;
        // `parse` checks the checksum and that the key is a curve point.
        // Base58Check is one to one, so equal keys mean equal text.
        if Xpub::parse(&k.text).as_ref() != Ok(&k.node) || !at_path(&k.node, &self.target.path) {
            return Ok(self.end(Reason::BadAccountKey));
        }
        if let Some(e) = &self.target.account {
            if !same_key(&e.xpub, &k.node) || e.fingerprint != k.fingerprint {
                return Ok(self.end(Reason::AccountChanged));
            }
        }
        Ok(match &self.op {
            Op::Enroll | Op::CheckAddress => {
                self.target.account = Some(Enrollment {
                    kind: self.target.kind,
                    xpub: k.node,
                    fingerprint: k.fingerprint,
                    account_path: self.target.path.clone(),
                });
                self.ask_address(false)
            }
            Op::Sign(s) => {
                let send = s.plan.sign_tx();
                self.ask(Stage::Signing, send)
            }
            // Unlocked now, so Features has the backup fields.
            Op::CheckBackup => self.initialize_again(),
        })
    }

    fn address(&mut self, body: &[u8]) -> Result<Step, BodyError> {
        let got = message::address(body)?;
        let address = match self.derived() {
            Some((a, _)) if a.as_bytes() == got => a,
            _ => return Ok(self.end(Reason::AddressMismatch)),
        };
        if matches!(self.stage, Stage::Silent) {
            self.stage = Stage::Compare;
            let grouped = self.device.is_some_and(|d| d.model.groups_addresses());
            return Ok(Step::event(Event::ReadyToCompare { address, grouped }));
        }
        // A locked device leaves out whether it uses a passphrase. It is
        // unlocked now, so read it again before the account is stored (§6).
        let unknown = self.device.is_some_and(|d| d.passphrase.is_none());
        Ok(if unknown && matches!(self.op, Op::Enroll) {
            self.initialize_again()
        } else {
            self.ask_owner()
        })
    }

    fn ask_owner(&mut self) -> Step {
        self.stage = Stage::Owner;
        Step::event(Event::AskOwner)
    }

    fn tx_request(&mut self, body: &[u8]) -> Result<Step, BodyError> {
        let r = message::tx_request(body)?;
        let Op::Sign(s) = &mut self.op else {
            return Ok(self.stop(Reason::Unexpected(message::TX_REQUEST)));
        };
        let answer = s.answer(&r);
        if r.kind == 3 {
            self.exchange = None;
        }
        Ok(match answer {
            Ok(Answer::Send(send)) => Step::send(send),
            Ok(Answer::Signed(tx)) => {
                self.stage = Stage::Over;
                Step::event(Event::Signed(tx))
            }
            Ok(Answer::Rejected(f)) => self.stop(Reason::BadTransaction(f)),
            Ok(Answer::Unfinished(e)) | Err(e) => self.stop(Reason::Request(e)),
        })
    }

    fn backup_matches(&mut self, body: &[u8]) -> Result<Step, BodyError> {
        message::success(body)?;
        self.stage = Stage::Over;
        Ok(Step::event(Event::BackupMatches))
    }
}
