//! Budgets for traffic that a peer sends without being asked (`docs/p2p-wire.md` §11, C6 to C8),
//! and for the transactions that it delivers (C16 and C21),
//! who shares them (G29), and which addresses have come most often (§11.3).

use super::peers::Group;
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Addresses whose budgets are remembered after they disconnect, and for how long (G29).
pub const MAX_REMEMBERED: usize = 20_000;
pub const REMEMBERED_FOR: Duration = Duration::from_secs(3_600);
/// Half of the connections of an address are forgotten after this time (§11.3).
pub const HALF_LIFE: Duration = Duration::from_secs(600);
/// Sites of one address group that count as one (§11.3). Many honest nodes are in the groups of a
/// few large hosters, but seldom several in one site.
pub const SITES: u64 = 100;

/// Parts of one token, chosen so that one token per 10 s is one part per nanosecond.
const TOKEN: i64 = 10_000_000_000;

/// The parts of `n` tokens.
fn parts(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX).saturating_mul(TOKEN)
}

/// A budget that refills at a steady rate up to its burst. A charge may take it below zero.
///
/// The numbers have 64 bits, because a node remembers thousands of budgets. That is enough for a
/// burst of 900 million tokens, and sums stop at the ends of the range.
#[derive(Debug, Clone)]
pub struct Bucket {
    burst: i64,
    per_nanosecond: i64,
    level: i64,
    at: Duration,
}

impl Bucket {
    /// A full budget of `burst` tokens that gets `per_10_s` tokens every 10 seconds.
    pub fn new(burst: u64, per_10_s: u64, now: Duration) -> Self {
        let burst = parts(burst);
        Bucket {
            burst,
            per_nanosecond: i64::try_from(per_10_s).unwrap_or(i64::MAX),
            level: burst,
            at: now,
        }
    }

    fn refill(&mut self, now: Duration) {
        let passed = i64::try_from(now.saturating_sub(self.at).as_nanos()).unwrap_or(i64::MAX);
        let gained = passed.saturating_mul(self.per_nanosecond);
        self.level = self.burst.min(self.level.saturating_add(gained));
        self.at = self.at.max(now);
    }

    /// When at least one token is there, which is `now` or later.
    pub fn open_at(&mut self, now: Duration) -> Duration {
        self.refill(now);
        let missing = TOKEN.saturating_sub(self.level);
        if missing <= 0 {
            return now;
        }
        let wait = missing.saturating_add(self.per_nanosecond - 1) / self.per_nanosecond;
        now + Duration::from_nanos(u64::try_from(wait).unwrap_or(u64::MAX))
    }

    /// Takes `n` tokens, also when that leaves less than zero.
    pub fn charge(&mut self, n: u64, now: Duration) {
        self.refill(now);
        self.level = self.level.saturating_sub(parts(n));
    }

    /// Gives back `n` tokens of an earlier charge.
    pub fn refund(&mut self, n: u64, now: Duration) {
        self.refill(now);
        self.level = self.burst.min(self.level.saturating_add(parts(n)));
    }

    pub fn is_open(&mut self, now: Duration) -> bool {
        self.open_at(now) == now
    }

    /// Takes as many of `n` tokens as there are.
    pub fn take_up_to(&mut self, n: usize, now: Duration) -> usize {
        self.refill(now);
        let whole = usize::try_from(self.level / TOKEN).unwrap_or(0);
        let taken = n.min(whole);
        self.level -= taken as i64 * TOKEN;
        taken
    }
}

/// What one address, or one outbound connection, may still send without being asked, and what it may
/// still cost with transactions.
#[derive(Debug)]
pub struct Budgets {
    /// C6, payload bytes.
    bytes: Bucket,
    /// C7.
    frames: Bucket,
    /// C8.
    addresses: Bucket,
    /// C16.
    pub signatures: Bucket,
    /// C21, payload bytes.
    pub transactions: Bucket,
}

impl Budgets {
    pub fn new(now: Duration) -> Self {
        Budgets {
            bytes: Bucket::new(1 << 20, 163_840, now),
            frames: Bucket::new(1_000, 500, now),
            addresses: Bucket::new(1_000, 1, now),
            signatures: Bucket::new(64, 80, now),
            transactions: Bucket::new(4 << 20, 163_840, now),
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

/// A network that several addresses belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Net {
    /// An IPv4 /24, or an IPv6 /48: what one customer can usually get.
    SiteV4([u8; 3]),
    SiteV6([u8; 6]),
    Group(Group),
}

impl Payer {
    fn group(self) -> Group {
        match self {
            Payer::V4([a, b, ..]) => Group::V4([a, b]),
            Payer::V6([a, b, c, d, ..]) => Group::V6([a, b, c, d]),
        }
    }

    /// Its site, then its group.
    fn nets(self) -> [Net; 2] {
        let site = match self {
            Payer::V4([a, b, c, _]) => Net::SiteV4([a, b, c]),
            Payer::V6([a, b, c, d, e, f, ..]) => Net::SiteV6([a, b, c, d, e, f]),
        };
        [site, Net::Group(self.group())]
    }
}

/// 1 in counts that fade. They have 32 bits after the binary point.
const ONE: u64 = 1 << 32;
/// What is left of [`ONE`] after a second: 2^(32 - 1/600).
const AFTER_A_SECOND: u64 = 4_290_008_420;

/// `count` times a `share` of at most [`ONE`].
fn times(count: u64, share: u64) -> u64 {
    u64::try_from((u128::from(count) * u128::from(share)) >> 32).unwrap_or(u64::MAX)
}

/// What is left of [`ONE`] after this time.
fn left_after(seconds: u64) -> u64 {
    let halvings = u32::try_from(seconds / HALF_LIFE.as_secs()).unwrap_or(u32::MAX);
    let mut left = ONE.checked_shr(halvings).unwrap_or(0);
    let mut rest = seconds % HALF_LIFE.as_secs();
    let mut factor = AFTER_A_SECOND;
    while rest > 0 {
        if rest % 2 == 1 {
            left = times(left, factor);
        }
        factor = times(factor, factor);
        rest /= 2;
    }
    left
}

/// How much came lately: a count that halves every [`HALF_LIFE`].
#[derive(Debug, Clone, Copy, Default)]
struct Recent {
    count: u64,
    /// The second in which something came last.
    at: Option<u64>,
}

impl Recent {
    /// What is left by now of one that came last time, 0 if nothing ever came.
    fn left_of_last(&self, now: Duration) -> u64 {
        self.at
            .map_or(0, |at| left_after(now.as_secs().saturating_sub(at)))
    }

    fn count(&self, now: Duration) -> u64 {
        times(self.count, self.left_of_last(now))
    }

    /// Adds `n`. Returns what to add one level up, where this counts as one: what has been lost of
    /// that one since the last time.
    fn add(&mut self, n: u64, now: Duration) -> u64 {
        let left = self.left_of_last(now);
        self.count = times(self.count, left).saturating_add(n);
        self.at = self.at.max(Some(now.as_secs()));
        ONE - left
    }
}

#[derive(Debug)]
struct Account {
    budgets: Arc<Mutex<Budgets>>,
    connections: usize,
    /// Its place in [`Ledger::left`] while it has no connection.
    left: Option<(Duration, u64)>,
    /// Its connections.
    recent: Recent,
}

#[derive(Debug, Default)]
struct NetUse {
    accounts: usize,
    /// The addresses of a site, or the sites of a group.
    recent: Recent,
}

/// Addresses without a connection, for choosing which to forget. Each has the time when it left,
/// and a number that counts up.
#[derive(Debug, Default)]
struct Left {
    /// In the order they left.
    all: BTreeSet<(Duration, u64, Payer)>,
    /// The same within each group.
    in_group: BTreeSet<(Group, Duration, u64, Payer)>,
    /// How many are in a group, and the number of the oldest.
    groups: HashMap<Group, (usize, u64)>,
    /// The same, the largest group last. Between two of the same size, the one with the older one.
    by_size: BTreeSet<(usize, Reverse<u64>, Group)>,
}

impl Left {
    fn insert(&mut self, at: Duration, n: u64, payer: Payer) {
        let group = payer.group();
        self.all.insert((at, n, payer));
        self.in_group.insert((group, at, n, payer));
        let size = self.groups.get(&group).map_or(0, |g| g.0);
        self.resize(group, size + 1);
    }

    fn remove(&mut self, at: Duration, n: u64, payer: Payer) {
        let group = payer.group();
        self.all.remove(&(at, n, payer));
        self.in_group.remove(&(group, at, n, payer));
        let size = self.groups.get(&group).map_or(0, |g| g.0);
        self.resize(group, size.saturating_sub(1));
    }

    fn resize(&mut self, group: Group, size: usize) {
        if let Some((size, oldest)) = self.groups.remove(&group) {
            self.by_size.remove(&(size, Reverse(oldest), group));
        }
        if let Some((_, n, _)) = self.oldest(group) {
            self.groups.insert(group, (size, n));
            self.by_size.insert((size, Reverse(n), group));
        }
    }

    fn oldest(&self, group: Group) -> Option<(Duration, u64, Payer)> {
        let from = (group, Duration::ZERO, 0, Payer::V4([0; 4]));
        let first = self.in_group.range(from..).next();
        let (_, at, n, payer) = *first.filter(|entry| entry.0 == group)?;
        Some((at, n, payer))
    }

    /// The next to forget: one that left too long ago, or if there are too many, the oldest of the
    /// largest group. If the oldest of all went, somebody with an IPv6 /48 could make the node
    /// forget everyone.
    fn surplus(&self, now: Duration) -> Option<(Duration, u64, Payer)> {
        let oldest = *self.all.first()?;
        if now > oldest.0 + REMEMBERED_FOR {
            return Some(oldest);
        }
        if self.all.len() <= MAX_REMEMBERED {
            return None;
        }
        self.oldest(self.by_size.last()?.2)
    }
}

/// The budgets of inbound addresses. Connections from one address share them, and a new
/// connection within an hour continues where the last one stopped.
///
/// It also counts who came lately, for the choice of whom to drop when many come at once.
#[derive(Debug, Default)]
pub struct Ledger {
    accounts: HashMap<Payer, Account>,
    /// The sites and groups of these accounts.
    nets: HashMap<Net, NetUse>,
    left: Left,
    counter: u64,
}

impl Ledger {
    /// The budgets for a new connection from this address. Each call needs one
    /// [`Ledger::disconnect`].
    pub fn connect(&mut self, ip: IpAddr, now: Duration) -> Arc<Mutex<Budgets>> {
        self.forget(now);
        let payer = Payer::of(ip);
        let nets = &mut self.nets;
        let account = self.accounts.entry(payer).or_insert_with(|| {
            for net in payer.nets() {
                nets.entry(net).or_default().accounts += 1;
            }
            Account {
                budgets: Arc::new(Mutex::new(Budgets::new(now))),
                connections: 0,
                left: None,
                recent: Recent::default(),
            }
        });
        account.connections += 1;
        if let Some((at, n)) = account.left.take() {
            self.left.remove(at, n, payer);
        }
        let mut one = account.recent.add(ONE, now);
        for net in payer.nets() {
            one = nets.entry(net).or_default().recent.add(one, now);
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
                self.left.insert(now, self.counter, payer);
            }
        }
        self.forget(now);
    }

    /// How crowded the place is that this address comes from (§11.3): its connections lately, times
    /// the addresses of its site, times a hundredth of the sites of its group. Each factor is
    /// rounded, and at least 1.
    pub fn crowding(&self, ip: IpAddr, now: Duration) -> u64 {
        let payer = Payer::of(ip);
        let own = self.accounts.get(&payer).map(|a| a.recent);
        let [site, group] = payer
            .nets()
            .map(|net| self.nets.get(&net).map(|n| n.recent));
        let factors = [(own, ONE), (site, ONE), (group, SITES * ONE)];
        let whole = factors.map(|(recent, unit)| {
            let count = recent.unwrap_or_default().count(now);
            (count.saturating_add(unit / 2) / unit).max(1)
        });
        whole.into_iter().fold(1, u64::saturating_mul)
    }

    /// Addresses remembered without a connection.
    pub fn remembered(&self) -> usize {
        self.left.all.len()
    }

    fn forget(&mut self, now: Duration) {
        while let Some((at, n, payer)) = self.left.surplus(now) {
            self.left.remove(at, n, payer);
            self.accounts.remove(&payer);
            for net in payer.nets() {
                if let Some(used) = self.nets.get_mut(&net) {
                    used.accounts -= 1;
                    if used.accounts == 0 {
                        self.nets.remove(&net);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_fade() {
        assert_eq!(left_after(0), ONE);
        assert_eq!(left_after(1), AFTER_A_SECOND);
        for (halvings, left) in [(1, ONE / 2), (2, ONE / 4), (32, 1), (33, 0), (1 << 40, 0)] {
            assert_eq!(left_after(600 * halvings), left);
        }
        // 600 single seconds halve it too, and in between, both ways agree.
        let mut left = ONE;
        for second in 1..=600 {
            left = times(left, AFTER_A_SECOND);
            assert!(left.abs_diff(left_after(second)) < 700, "{second}");
        }
        assert!(left.abs_diff(ONE / 2) < 700, "{left}");
        // Two thirds of a half-life leave 2^(-2/3) = 0.62996.
        assert_eq!(left_after(400) * 100_000 / ONE, 62_996);
    }
}
