//! Budgets for traffic that a peer sends without being asked (`docs/p2p-wire.md` §11, C6 to C8),
//! and who shares them (G29).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Addresses whose budgets are remembered after they disconnect, and for how long (G29).
pub const MAX_REMEMBERED: usize = 20_000;
pub const REMEMBERED_FOR: Duration = Duration::from_secs(3_600);

/// Parts of one token, chosen so that one token per 10 s is one part per nanosecond.
const TOKEN: i128 = 10_000_000_000;

/// A budget that refills at a steady rate up to its burst. A charge may take it below zero.
#[derive(Debug, Clone)]
pub struct Bucket {
    burst: i128,
    per_nanosecond: i128,
    level: i128,
    at: Duration,
}

impl Bucket {
    /// A full budget of `burst` tokens that gets `per_10_s` tokens every 10 seconds.
    pub fn new(burst: u64, per_10_s: u64, now: Duration) -> Self {
        let burst = i128::from(burst) * TOKEN;
        Bucket {
            burst,
            per_nanosecond: i128::from(per_10_s),
            level: burst,
            at: now,
        }
    }

    fn refill(&mut self, now: Duration) {
        let passed = now.saturating_sub(self.at).as_nanos() as i128;
        self.level = self.burst.min(self.level + passed * self.per_nanosecond);
        self.at = self.at.max(now);
    }

    /// When at least one token is there, which is `now` or later.
    pub fn open_at(&mut self, now: Duration) -> Duration {
        self.refill(now);
        let missing = TOKEN - self.level;
        if missing <= 0 {
            return now;
        }
        let wait = (missing + self.per_nanosecond - 1) / self.per_nanosecond;
        now + Duration::from_nanos(u64::try_from(wait).unwrap_or(u64::MAX))
    }

    /// Takes `n` tokens, also when that leaves less than zero.
    pub fn charge(&mut self, n: u64, now: Duration) {
        self.refill(now);
        self.level -= i128::from(n) * TOKEN;
    }

    /// Takes as many of `n` tokens as there are.
    pub fn take_up_to(&mut self, n: usize, now: Duration) -> usize {
        self.refill(now);
        let whole = usize::try_from(self.level / TOKEN).unwrap_or(0);
        let taken = n.min(whole);
        self.level -= taken as i128 * TOKEN;
        taken
    }
}

/// What one address, or one outbound connection, may still send without being asked.
#[derive(Debug)]
pub struct Budgets {
    /// C6, payload bytes.
    bytes: Bucket,
    /// C7.
    frames: Bucket,
    /// C8.
    addresses: Bucket,
}

impl Budgets {
    pub fn new(now: Duration) -> Self {
        Budgets {
            bytes: Bucket::new(1 << 20, 163_840, now),
            frames: Bucket::new(1_000, 500, now),
            addresses: Bucket::new(1_000, 1, now),
        }
    }

    /// When the next frame may be read, which is `now` or later.
    pub fn open_at(&mut self, now: Duration) -> Duration {
        self.bytes.open_at(now).max(self.frames.open_at(now))
    }

    /// Charges one frame that nobody asked for.
    pub fn charge(&mut self, payload: u32, now: Duration) {
        self.bytes.charge(payload.into(), now);
        self.frames.charge(1, now);
    }

    /// How many of `n` addresses may be processed.
    pub fn addresses(&mut self, n: usize, now: Duration) -> usize {
        self.addresses.take_up_to(n, now)
    }
}

/// Who shares a budget: one IPv4 address, or one IPv6 /64, which one customer usually controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Payer {
    V4([u8; 4]),
    V6([u8; 8]),
}

impl Payer {
    pub fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Payer::V4(v4.octets()),
            IpAddr::V6(v6) => {
                let [a, b, c, d, e, f, g, h, ..] = v6.octets();
                Payer::V6([a, b, c, d, e, f, g, h])
            }
        }
    }
}

#[derive(Debug)]
struct Account {
    budgets: Arc<Mutex<Budgets>>,
    connections: usize,
    /// Its place in [`Ledger::left`] while it has no connection.
    left: Option<(Duration, u64)>,
}

/// The budgets of inbound addresses. Connections from one address share them, and a new
/// connection within an hour continues where the last one stopped.
#[derive(Debug, Default)]
pub struct Ledger {
    accounts: HashMap<Payer, Account>,
    /// Addresses without a connection, in the order they left.
    left: BTreeSet<(Duration, u64, Payer)>,
    counter: u64,
}

impl Ledger {
    /// The budgets for a new connection from this address. Each call needs one
    /// [`Ledger::disconnect`].
    pub fn connect(&mut self, ip: IpAddr, now: Duration) -> Arc<Mutex<Budgets>> {
        self.forget(now);
        let payer = Payer::of(ip);
        let account = self.accounts.entry(payer).or_insert_with(|| Account {
            budgets: Arc::new(Mutex::new(Budgets::new(now))),
            connections: 0,
            left: None,
        });
        account.connections += 1;
        if let Some((at, n)) = account.left.take() {
            self.left.remove(&(at, n, payer));
        }
        account.budgets.clone()
    }

    pub fn disconnect(&mut self, ip: IpAddr, now: Duration) {
        let payer = Payer::of(ip);
        if let Some(account) = self.accounts.get_mut(&payer) {
            account.connections -= 1;
            if account.connections == 0 {
                self.counter += 1;
                account.left = Some((now, self.counter));
                self.left.insert((now, self.counter, payer));
            }
        }
        self.forget(now);
    }

    /// Addresses remembered without a connection.
    pub fn remembered(&self) -> usize {
        self.left.len()
    }

    fn forget(&mut self, now: Duration) {
        while let Some(&(at, n, payer)) = self.left.first() {
            let old = now > at + REMEMBERED_FOR;
            if !old && self.left.len() <= MAX_REMEMBERED {
                break;
            }
            self.left.remove(&(at, n, payer));
            self.accounts.remove(&payer);
        }
    }
}
