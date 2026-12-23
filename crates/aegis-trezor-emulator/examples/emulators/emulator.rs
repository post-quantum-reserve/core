//! One emulator process, its two UDP ports, and the owner who reads its screen
//! and presses its buttons.

use std::io::ErrorKind;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use aegis_trezor::{ButtonRequest, End, Event, Firmware, Session, Step};
use serde_json::Value;

use crate::support::{b, fields, i, messages, packets, V};

/// How long any one operation may take.
const LIMIT: Duration = Duration::from_secs(90);
/// The published binaries name a loader that only their build system has.
const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

// ButtonRequest codes, from trezorlib (see the README).
pub const ADDRESS: u32 = 10;
const PIN_ENTRY: u32 = 20;
const PASSPHRASE_ENTRY: u32 = 19;

/// What the device shows, and the ButtonRequest it came with.
#[derive(Clone, Debug)]
pub struct Screen {
    pub button: ButtonRequest,
    /// Every text on the screen, joined, with all white space removed.
    pub text: String,
    /// The screen as the device describes it.
    pub raw: String,
    /// How often the owner has already acted since this ButtonRequest.
    pub acted: u32,
}

impl Screen {
    pub fn has(&self, part: &str) -> bool {
        self.raw.contains(part)
    }
}

/// What the owner does about a screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Act {
    Yes,
    No,
    /// Turn to the next page.
    Next,
    Type(String),
    /// Press cancel on the phone.
    PhoneCancels,
    /// Walk away: the phone's side goes silent and the session is dropped.
    Drop,
}

/// The usual owner: reads every page, says yes, and types `pin` and
/// `passphrase` where the device asks for them.
#[derive(Clone, Default)]
pub struct Owner {
    pub pin: String,
    pub passphrase: String,
}

impl Owner {
    pub fn act(&self, s: &Screen) -> Act {
        match s.button.code {
            Some(PIN_ENTRY) => Act::Type(self.pin.clone()),
            Some(PASSPHRASE_ENTRY) => Act::Type(self.passphrase.clone()),
            _ if s.acted + 1 < s.button.pages.unwrap_or(1) => Act::Next,
            // The Safe 5 turns to the amount this way without counting it as a
            // page. "Yes" would accept it unseen.
            _ if s.has("SwipeContent") && !s.has("PromptScreen") => Act::Next,
            _ => Act::Yes,
        }
    }
}

/// What one operation left behind.
#[derive(Debug, Default)]
pub struct Outcome {
    pub events: Vec<Event>,
    pub screens: Vec<Screen>,
}

impl Outcome {
    pub fn last(&self) -> Option<&Event> {
        self.events.last()
    }

    pub fn end(&self) -> Option<&End> {
        match self.last() {
            Some(Event::Ended(e)) => Some(e),
            _ => None,
        }
    }

    /// All the text of the screens with this ButtonRequest code, in order.
    pub fn text(&self, code: u32) -> String {
        let with = |s: &&Screen| s.button.code == Some(code);
        self.screens
            .iter()
            .filter(with)
            .map(|s| s.text.as_str())
            .collect()
    }

    /// Whether these screens show the whole of `address`, on one page or, as
    /// the newest Safe 3 does with a long one, on two that meet at "...".
    pub fn shows(&self, code: u32, address: &str) -> bool {
        let with = |s: &&Screen| s.button.code == Some(code);
        let pages: Vec<_> = self.screens.iter().filter(with).map(|s| &s.text).collect();
        let split = |k: usize| {
            let (a, b) = address.split_at(k);
            let (a, b) = (format!("{a}..."), format!("...{b}"));
            pages
                .windows(2)
                .any(|p| p[0].contains(&a) && p[1].contains(&b))
        };
        pages.iter().any(|p| p.contains(address)) || (1..address.len()).any(split)
    }

    pub fn all_text(&self) -> String {
        self.screens.iter().map(|s| s.text.as_str()).collect()
    }
}

/// Packets collected into whole messages.
#[derive(Default)]
struct Inbox(Vec<[u8; 64]>);

impl Inbox {
    fn push(&mut self, p: [u8; 64]) -> Option<(u16, Vec<u8>)> {
        self.0.push(p);
        let first = self.0[0];
        let len = u32::from_be_bytes(first[5..9].try_into().unwrap()) as usize;
        if self.0.len() * 63 < len + 8 {
            return None;
        }
        messages(&std::mem::take(&mut self.0)).pop()
    }
}

/// What the phone's side is given, and what it wants done.
enum In<'a> {
    Packet(&'a [u8; 64]),
    Cancel,
}

#[derive(Default)]
struct Reply {
    send: Vec<[u8; 64]>,
    prompt: Option<ButtonRequest>,
    /// The device has moved on, so the last prompt is no longer up.
    moved: bool,
    done: bool,
}

pub struct Emulator {
    exe: PathBuf,
    dir: PathBuf,
    port: u16,
    /// What DebugLinkGetState asks for: 2 waits until a screen is up. Firmware
    /// before 2.8.6 waits for the next one instead, so there it is 0.
    wait: u64,
    child: Child,
    normal: UdpSocket,
    debug: UdpSocket,
    debug_in: Inbox,
    /// When a screen was asked for that has not arrived yet.
    asked: Option<Instant>,
}

impl Drop for Emulator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn socket(port: u16) -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.connect(("127.0.0.1", port)).unwrap();
    s
}

/// The next packet, if one comes in time.
fn read(s: &UdpSocket, wait: Duration) -> Option<[u8; 64]> {
    s.set_read_timeout(Some(wait)).unwrap();
    let mut p = [0; 65];
    match s.recv(&mut p) {
        Ok(64) => Some(p[..64].try_into().unwrap()),
        _ => None,
    }
}

fn launch(exe: &Path, dir: &Path, port: u16) -> Child {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("log"))
        .unwrap();
    Command::new(LOADER)
        .arg(exe)
        .args(["-O0", "-X", "heapsize=20M", "-m", "main"])
        .current_dir(dir)
        .env("TREZOR_PROFILE_DIR", dir)
        .env("TREZOR_UDP_IP", "127.0.0.1")
        .env("TREZOR_UDP_PORT", port.to_string())
        .env("SDL_VIDEODRIVER", "dummy")
        .env("TREZOR_DISABLE_ANIMATION", "1")
        .env("TREZOR_DISABLE_FADE", "1")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("start the emulator")
}

impl Emulator {
    /// An empty device.
    pub fn start(exe: &Path, firmware: Firmware, port: u16) -> Emulator {
        let dir =
            std::env::temp_dir().join(format!("aegis-emulator-{}-{port}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let mut e = Emulator {
            child: launch(exe, &dir, port),
            exe: exe.to_owned(),
            dir,
            port,
            wait: if firmware < Firmware(2, 8, 6) { 0 } else { 2 },
            normal: socket(port),
            debug: socket(port + 1),
            debug_in: Inbox::default(),
            asked: None,
        };
        assert!(e.comes_up(LIMIT), "the emulator does not answer");
        e
    }

    /// Unplug it and plug it in again. Says whether it answers in time.
    pub fn replug(&mut self, limit: Duration) -> bool {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.child = launch(&self.exe, &self.dir, self.port);
        self.normal = socket(self.port);
        self.debug = socket(self.port + 1);
        self.debug_in = Inbox::default();
        self.asked = None;
        self.comes_up(limit)
    }

    /// Whether it runs but has opened neither of its ports. To a phone, a real
    /// one like that is not attached at all.
    pub fn is_absent(&mut self) -> bool {
        let refused = |s: &UdpSocket| {
            let _ = s.send(b"PINGPING");
            s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            matches!(s.recv(&mut [0; 64]), Err(e) if e.kind() == ErrorKind::ConnectionRefused)
        };
        self.child.try_wait().unwrap().is_none() && refused(&self.normal) && refused(&self.debug)
    }

    fn comes_up(&mut self, limit: Duration) -> bool {
        let start = Instant::now();
        for s in [&self.normal, &self.debug] {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    let log = std::fs::read_to_string(self.dir.join("log")).unwrap_or_default();
                    panic!("the emulator stopped ({status}):\n{log}");
                }
                if start.elapsed() > limit {
                    return false;
                }
                let _ = s.send(b"PINGPING");
                s.set_read_timeout(Some(Duration::from_millis(200)))
                    .unwrap();
                let mut p = [0; 64];
                if matches!(s.recv(&mut p), Ok(8)) && p.starts_with(b"PONGPONG") {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            // Answers to earlier pings.
            while read(s, Duration::from_millis(50)).is_some() {}
        }
        true
    }

    /// Put published test words on an empty device (LoadDevice).
    pub fn load(&mut self, words: &str, more: &[Vec<u8>]) {
        self.tell(13, &[b(1, words.as_bytes()), more.concat()].concat());
    }

    /// Lock the device (LockDevice). It needs a PIN for that to matter.
    pub fn lock(&mut self) {
        self.tell(24, &[]);
    }

    /// Field `n` of the device's Features, if it is there and a number.
    pub fn feature(&self, n: u64) -> Option<u64> {
        self.normal.send(&packets(0, &[])[0]).unwrap();
        let mut inbox = Inbox::default();
        loop {
            let p = read(&self.normal, Duration::from_secs(5)).expect("Features");
            if let Some((kind, body)) = inbox.push(p) {
                assert_eq!(kind, 17);
                return fields(&body).into_iter().find_map(|(k, v)| match v {
                    V::I(v) if k == n => Some(v),
                    _ => None,
                });
            }
        }
    }

    /// Send only the start of a message, as an app that was killed would.
    pub fn half_a_message(&self) {
        let ps = packets(22, &[0; 200]);
        self.normal.send(&ps[0]).unwrap();
    }

    /// Whether the device is running and says nothing at all to these packets.
    pub fn ignores(&mut self, ps: &[aegis_trezor::Packet]) -> bool {
        for p in ps {
            self.normal.send(p.as_bytes()).unwrap();
        }
        read(&self.normal, Duration::from_secs(5)).is_none()
            && self.child.try_wait().unwrap().is_none()
    }

    /// A test-only message that is not part of `aegis-trezor`, answered with
    /// Success once the owner has said yes.
    fn tell(&mut self, kind: u16, body: &[u8]) {
        let mut inbox = Inbox::default();
        let mut result = None;
        let owner = Owner::default();
        self.pump(packets(kind, body), &mut |s| owner.act(s), &mut |x| {
            let In::Packet(p) = x else { unreachable!() };
            let mut r = Reply::default();
            match inbox.push(*p) {
                None => {}
                Some((26, body)) => {
                    r.send = packets(27, &[]);
                    let f = fields(&body);
                    let code = f.iter().find(|x| x.0 == 1).map(|x| match x.1 {
                        V::I(v) => v as u32,
                        _ => panic!(),
                    });
                    r.prompt = Some(ButtonRequest {
                        code,
                        pages: None,
                        screen: String::new(),
                    });
                }
                Some((answer, _)) => {
                    result = Some(answer);
                    r.done = true;
                }
            }
            r
        });
        assert_eq!(result, Some(2), "message {kind}");
    }

    /// Run one session to its end, as the app would. Where the owner compares
    /// an address, the device must have shown the very one the phone had, in
    /// groups of four characters, as the phone was told.
    pub fn run(
        &mut self,
        session: (Session, Vec<aegis_trezor::Packet>),
        owner: &mut dyn FnMut(&Screen) -> Act,
    ) -> Outcome {
        let o = self.run_comparing(session, owner, true);
        if o.events.contains(&Event::AskOwner) {
            let on_phone = o.events.iter().find_map(|e| match e {
                Event::ReadyToCompare { address, grouped } => Some((address, *grouped)),
                _ => None,
            });
            let (on_phone, grouped) = on_phone.expect("an address to compare");
            // The first group of a regtest address, on its own.
            let group = |s: &Screen| s.button.code == Some(ADDRESS) && s.has(r#""bcrt""#);
            assert!(grouped && o.screens.iter().any(group), "{:?}", o.screens);
            assert!(o.shows(ADDRESS, on_phone), "{on_phone}: {:?}", o.screens);
        }
        o
    }

    /// The same, where the owner says whether the two screens match.
    pub fn run_comparing(
        &mut self,
        (mut s, first): (Session, Vec<aegis_trezor::Packet>),
        owner: &mut dyn FnMut(&Screen) -> Act,
        same: bool,
    ) -> Outcome {
        let raw =
            |ps: &[aegis_trezor::Packet]| ps.iter().map(|p| *p.as_bytes()).collect::<Vec<_>>();
        let mut events = vec![];
        let screens = self.pump(raw(&first), owner, &mut |x| {
            let mut queue = vec![match x {
                In::Packet(p) => s.receive(p).expect("the session is open"),
                In::Cancel => s.cancel().expect("the session is open"),
            }];
            let mut r = Reply::default();
            while let Some(Step { send, events: new }) = queue.pop() {
                r.moved |= !send.is_empty() || !new.is_empty();
                r.send.extend(raw(&send));
                for e in new {
                    match &e {
                        Event::Enrolled(_) => println!("    Enrolled"),
                        Event::Signed(_) => println!("    Signed"),
                        e => println!("    {e:?}"),
                    }
                    match &e {
                        Event::LookAtDevice(b) => r.prompt = Some(b.clone()),
                        Event::ReadyToCompare { .. } => queue.push(s.address_on_screen().unwrap()),
                        Event::AskOwner => queue.push(s.screens_matched(same).unwrap()),
                        Event::Enrolled(_)
                        | Event::AddressMatched
                        | Event::Signed(_)
                        | Event::BackupMatches
                        | Event::Ended(_) => r.done = true,
                        _ => {}
                    }
                    events.push(e);
                }
            }
            r
        });
        Outcome { events, screens }
    }

    fn pump(
        &mut self,
        first: Vec<[u8; 64]>,
        owner: &mut dyn FnMut(&Screen) -> Act,
        phone: &mut dyn FnMut(In) -> Reply,
    ) -> Vec<Screen> {
        let start = Instant::now();
        let mut screens = vec![];
        let mut prompt: Option<(ButtonRequest, u32)> = None;
        let mut reply = Reply {
            send: first,
            ..Reply::default()
        };
        loop {
            for p in &reply.send {
                self.normal.send(p).unwrap();
            }
            if reply.done {
                return screens;
            }
            if reply.moved {
                prompt = None;
            }
            if let Some(b) = reply.prompt.take() {
                prompt = Some((b, 0));
            }
            reply = Reply::default();
            assert!(
                start.elapsed() < LIMIT,
                "no end in time; last screen: {:?}",
                screens.last()
            );
            // The device's own messages come first, so that the owner acts
            // only on a screen the device is really waiting on.
            let wait = if prompt.is_some() { 100 } else { 1_000 };
            if let Some(p) = read(&self.normal, Duration::from_millis(wait)) {
                reply = phone(In::Packet(&p));
                continue;
            }
            let Some((button, acted)) = &mut prompt else {
                continue;
            };
            let Some(raw) = self.screen() else { continue };
            if let Some(p) = read(&self.normal, Duration::from_millis(50)) {
                reply = phone(In::Packet(&p));
                continue;
            }
            let screen = Screen {
                button: button.clone(),
                text: all_text(&raw),
                raw,
                acted: *acted,
            };
            if screen.has("Homescreen") {
                continue;
            }
            let act = owner(&screen);
            println!("      {} -> {act:?}", screen.raw);
            *acted += 1;
            let decision = match &act {
                Act::Yes => i(1, 1),
                Act::No => i(1, 0),
                Act::Next => i(2, 0),
                Act::Type(t) => b(3, t.as_bytes()),
                Act::PhoneCancels => {
                    screens.push(screen);
                    reply = phone(In::Cancel);
                    assert!(!reply.send.is_empty(), "the device is told to cancel");
                    continue;
                }
                Act::Drop => return screens,
            };
            screens.push(screen);
            for p in packets(100, &decision) {
                self.debug.send(&p).unwrap();
            }
        }
    }

    /// The device's screen, waiting until one is up. `None` if none comes yet.
    fn screen(&mut self) -> Option<String> {
        // An answer can get lost at the end of an operation, so ask again.
        if self
            .asked
            .is_none_or(|t| t.elapsed() > Duration::from_secs(5))
        {
            for p in packets(101, &i(3, self.wait)) {
                self.debug.send(&p).unwrap();
            }
            self.asked = Some(Instant::now());
        }
        while let Some(p) = read(&self.debug, Duration::from_millis(200)) {
            if let Some((kind, body)) = self.debug_in.push(p) {
                if kind == 102 {
                    self.asked = None;
                    return Some(tokens(&body)).filter(|t| !t.is_empty());
                }
            }
        }
        None
    }
}

/// DebugLinkState field 13: the screen, in pieces.
fn tokens(body: &[u8]) -> String {
    let all: Vec<u8> = fields(body)
        .into_iter()
        .filter_map(|(n, v)| match v {
            V::B(v) if n == 13 => Some(v),
            _ => None,
        })
        .flatten()
        .collect();
    String::from_utf8_lossy(&all).into_owned()
}

fn all_text(raw: &str) -> String {
    fn walk(v: &Value, out: &mut String) {
        match v {
            Value::String(s) => out.extend(s.chars().filter(|c| !c.is_whitespace())),
            Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            Value::Object(o) => o
                .iter()
                .filter(|(k, _)| *k != "component")
                .for_each(|(_, v)| walk(v, out)),
            _ => {}
        }
    }
    let mut out = String::new();
    if let Ok(v) = serde_json::from_str(raw) {
        walk(&v, &mut out);
    }
    out
}
