//! What each miner has earned and what the next block pays (`docs/mining-pool.md` §§3 to 5).
//!
//! Every block pays its whole reward to miners. What a miner has earned beyond its payments is its
//! *credit*, and what it was paid beyond its earnings is its *advance*. A balance is one or the
//! other, and all balances together are always 0: nobody, and not the operator, holds the rest.

use crate::share::BLOCK_UNITS;
use core_types::Hash32;
use std::cmp::Reverse;
use std::collections::BTreeMap;

/// A miner's number in the log, in the order of arrival.
pub type Miner = u32;

/// What a pool promises its miners. It cannot change while the pool runs, because the log commits
/// to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    /// A block pays for the latest work, up to this many blocks' worth.
    pub window_blocks: u64,
    /// Outputs of a block, as long as they are enough.
    pub usual_payees: usize,
    /// Outputs of a block if fewer would mean too large advances.
    pub most_payees: usize,
    /// A smaller claim waits.
    pub least_payout_atoms: u64,
    /// The smallest shares are worth `2^-max_level` blocks.
    pub max_level: u8,
}

impl Rules {
    pub const DEFAULT: Rules = Rules {
        window_blocks: 8,
        usual_payees: 100,
        most_payees: 1_000,
        least_payout_atoms: 100_000,
        max_level: 10,
    };

    /// Whether the arithmetic of this module is exact and a block has room for the payees.
    pub fn sound(&self) -> bool {
        (1..=64).contains(&self.window_blocks)
            && (1..=self.most_payees).contains(&self.usual_payees)
            && self.most_payees <= core_types::codec::MAX_TX_OUTPUTS
            && self.max_level <= 20
    }
}

/// A miner's part of the window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Work {
    /// 2^32 for each block's worth.
    pub units: u64,
    /// The sum over these units of the units that can still come before they leave the window.
    pub ahead: u128,
}

/// A block that the pool found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub id: Hash32,
    pub height: u64,
    pub paid: Vec<(Miner, u64)>,
    /// Earned minus paid, for everybody who has either. The sum is 0.
    changes: Vec<(Miner, i64)>,
}

/// What earlier blocks left open for a miner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Account {
    /// The credit, or the advance as a negative number.
    pub balance: i64,
    /// The block, by its place among the pool's blocks, since which the miner waits for a payment.
    since: Option<usize>,
}

/// What a miner could be paid by the next block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    pub miner: Miner,
    /// The balance and the part of this reward.
    pub atoms: i64,
    /// The most that the miner may be paid on top.
    pub advance: u64,
    since: Option<usize>,
}

/// The work and the blocks of the pool, without their proofs.
#[derive(Debug, Clone, Default)]
pub struct Book {
    shares: Vec<(Miner, u64)>,
    found: Vec<Found>,
}

impl Book {
    pub fn add_share(&mut self, miner: Miner, units: u64) {
        self.shares.push((miner, units));
    }

    pub fn shares(&self) -> usize {
        self.shares.len()
    }

    /// All work, 2^32 for each block's worth.
    pub fn units(&self) -> u128 {
        self.shares
            .iter()
            .map(|(_, units)| u128::from(*units))
            .sum()
    }

    pub fn found(&self) -> &[Found] {
        &self.found
    }

    /// The work that a block pays for if the first `shares` shares came before it.
    pub fn window(&self, rules: &Rules, shares: usize) -> BTreeMap<Miner, Work> {
        let size = rules.window_blocks * BLOCK_UNITS;
        let mut newer = 0;
        let mut window: BTreeMap<Miner, Work> = BTreeMap::new();
        for &(miner, units) in self.shares.iter().take(shares).rev() {
            let units = units.min(size - newer);
            if units == 0 {
                break;
            }
            newer += units;
            let work = window.entry(miner).or_default();
            work.units += units;
            work.ahead += u128::from(units) * u128::from(size - newer);
        }
        window
    }

    /// Records a block that was built after `shares` shares and pays `paid`.
    pub fn add_found(
        &mut self,
        rules: &Rules,
        (id, height): (Hash32, u64),
        shares: usize,
        paid: Vec<(Miner, u64)>,
    ) {
        let reward = paid.iter().map(|(_, atoms)| atoms).sum();
        let window = self.window(rules, shares);
        let mut changes: BTreeMap<Miner, i64> = BTreeMap::new();
        // Without any work before it, the block belongs to whoever it pays.
        if !window.is_empty() {
            for (miner, atoms) in earnings(&window, reward) {
                *changes.entry(miner).or_default() += atoms as i64;
            }
            for &(miner, atoms) in &paid {
                *changes.entry(miner).or_default() -= atoms as i64;
            }
        }
        self.found.push(Found {
            id,
            height,
            paid,
            changes: changes.into_iter().collect(),
        });
    }

    /// The balances after the blocks whose place `counts` accepts. The others are not in the active
    /// chain, so their payments never happened.
    pub fn accounts(&self, counts: impl Fn(usize) -> bool) -> BTreeMap<Miner, Account> {
        let mut accounts: BTreeMap<Miner, Account> = BTreeMap::new();
        for (at, found) in self.found.iter().enumerate().filter(|(at, _)| counts(*at)) {
            for &(miner, change) in &found.changes {
                let account = accounts.entry(miner).or_default();
                account.balance += change;
                if account.balance <= 0 {
                    account.since = None;
                }
                if account.balance > 0 && account.since.is_none() {
                    account.since = Some(at);
                }
            }
            for (miner, _) in &found.paid {
                if let Some(account) = accounts.get_mut(miner) {
                    account.since = account.since.map(|_| at);
                }
            }
        }
        accounts
    }

    /// Everybody's claim on a block that pays `reward`, comes after the first `shares` shares and
    /// extends a chain with the blocks that `counts` accepts. The claims add up to `reward`, unless
    /// there is no work yet. `reward` is at most all coins there can be, 21,000,000. Much larger
    /// numbers would not fit into the arithmetic.
    pub fn claims(
        &self,
        rules: &Rules,
        shares: usize,
        reward: u64,
        counts: impl Fn(usize) -> bool,
    ) -> Vec<Claim> {
        let window = self.window(rules, shares);
        let earned = earnings(&window, reward);
        let mut accounts = self.accounts(counts);
        for &(miner, atoms) in &earned {
            accounts.entry(miner).or_default().balance += atoms as i64;
        }
        let size = u128::from(rules.window_blocks * BLOCK_UNITS);
        let claims = accounts.into_iter().map(|(miner, account)| {
            // The work still in the window will earn about `reward * ahead / (size * BLOCK_UNITS)`:
            // a block comes with every `BLOCK_UNITS` of new work, and pays `reward / size` for a unit.
            let ahead = window.get(&miner).map_or(0, |work| work.ahead);
            Claim {
                miner,
                atoms: account.balance,
                advance: (u128::from(reward) * ahead / size / u128::from(BLOCK_UNITS) / 4) as u64,
                since: account.since,
            }
        });
        claims.collect()
    }
}

/// Splits `reward` in proportion to the work, down to the atom.
fn earnings(window: &BTreeMap<Miner, Work>, reward: u64) -> Vec<(Miner, u64)> {
    let work = window.iter().map(|(&miner, work)| (miner, work.units));
    in_proportion(reward, &work.collect::<Vec<_>>())
}

/// Splits `atoms` in proportion to the weights, which are below 2^64 together. Rounding leaves less
/// than one atom for each, and the first ones get these. Empty if all weights are 0.
fn in_proportion(atoms: u64, weights: &[(Miner, u64)]) -> Vec<(Miner, u64)> {
    let sum: u128 = weights.iter().map(|(_, weight)| u128::from(*weight)).sum();
    if sum == 0 {
        return Vec::new();
    }
    let part = |weight: u64| (u128::from(atoms) * u128::from(weight) / sum) as u64;
    let mut parts: Vec<_> = weights.iter().map(|&(m, w)| (m, part(w))).collect();
    let mut left = atoms - parts.iter().map(|(_, atoms)| atoms).sum::<u64>();
    for (_, atoms) in &mut parts {
        if left == 0 {
            break;
        }
        *atoms += 1;
        left -= 1;
    }
    parts
}

/// The order in which claims get an output. Every fourth place goes to the one that has waited
/// longest, so that a miner who has left is paid too, and the others to the largest claims. Those
/// below the least payout come last.
fn in_order(rules: &Rules, claims: &[Claim]) -> (Vec<Claim>, usize) {
    let least = i64::try_from(rules.least_payout_atoms).unwrap_or(i64::MAX);
    let mut by_size: Vec<Claim> = claims.iter().filter(|c| c.atoms > 0).copied().collect();
    by_size.sort_by_key(|c| (Reverse(c.atoms), c.miner));
    let due = by_size.partition_point(|c| c.atoms >= least);
    let small = by_size.split_off(due);
    let mut by_wait = by_size.clone();
    by_wait.sort_by_key(|c| (c.since.unwrap_or(usize::MAX), Reverse(c.atoms), c.miner));

    let mut taken = std::collections::BTreeSet::new();
    let (mut by_size, mut by_wait) = (by_size.into_iter(), by_wait.into_iter());
    let mut order = Vec::new();
    while order.len() < due {
        let queue = if order.len() % 4 == 3 {
            &mut by_wait
        } else {
            &mut by_size
        };
        match queue.find(|c| !taken.contains(&c.miner)) {
            Some(claim) => {
                taken.insert(claim.miner);
                order.push(claim);
            }
            None => break,
        }
    }
    order.extend(small);
    (order, due)
}

/// The outputs of a block that pays `reward`, which is what the claims add up to.
///
/// The outputs always add up to `reward`. If the paid claims are less than that, because others
/// wait, the rest is an advance to those who are paid. If they are more, because of earlier
/// advances, each is paid a little less, and the rest stays as credit.
pub fn split(rules: &Rules, claims: &[Claim], reward: u64) -> Vec<(Miner, u64)> {
    let (order, due) = in_order(rules, claims);
    if reward == 0 || order.is_empty() {
        return Vec::new();
    }
    let (mut claimed, mut room, mut count) = (0u64, 0u64, 0);
    for claim in &order {
        let enough = claimed.saturating_add(room) >= reward;
        let limit = if enough {
            due.clamp(1, rules.usual_payees)
        } else {
            rules.most_payees
        };
        if count >= limit {
            break;
        }
        claimed += claim.atoms as u64;
        room = room.saturating_add(claim.advance);
        count += 1;
    }
    let paid = &order[..count];
    let sizes: Vec<_> = paid.iter().map(|c| (c.miner, c.atoms as u64)).collect();
    if claimed >= reward {
        let mut parts = in_proportion(reward, &sizes);
        parts.retain(|(_, atoms)| *atoms > 0);
        return parts;
    }
    let mut rooms: Vec<_> = paid.iter().map(|c| (c.miner, c.advance)).collect();
    if room == 0 {
        rooms.clone_from(&sizes);
    }
    let advances = in_proportion(reward - claimed, &rooms);
    let pairs = sizes.into_iter().zip(advances);
    pairs.map(|((miner, a), (_, b))| (miner, a + b)).collect()
}
