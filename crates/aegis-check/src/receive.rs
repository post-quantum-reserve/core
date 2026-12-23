//! The next address for the Receive screen (`aegis/phone-verifier.md` §4.4).
//!
//! [`State::give_out`] picks the address, records it as given out and commits
//! that record before it returns the address, so an app killed the moment the
//! address appears never offers it to a second payer. Giving out an address
//! changes no rule in §5: nothing in [`crate::rules`] reads the record.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::rules::{Account, Bytes, Chain, DerivedKey};
use crate::state::{Error, State, Store};
use crate::time::Clocks;

/// The furthest an offered address may be past the highest external index with
/// a confirmed payment, however wide the owner's window is: other wallets
/// commonly stop looking after 20 unused addresses (§4.4).
pub const MAX_RECEIVE_GAP: u32 = 20;

/// An address the Receive screen may show. Only [`State::give_out`] makes one,
/// once its script is in durable storage.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Receive {
    /// Index on the external chain.
    pub index: u32,
    pub script: Bytes,
    /// No new address was left within the limit, so this is the oldest one
    /// given out before that no known transaction pays. The screen says so.
    pub given_before: bool,
}

impl State {
    /// The external keys within the limits of [`State::give_out`] whose address
    /// is neither in `paid` nor reserved, given out before or not.
    fn receivable<'a>(&self, account: &'a Account, paid: &[Bytes]) -> Vec<&'a DerivedKey> {
        // The first index past the limit: 0 to 19 in an account with no history.
        let first = account
            .highest_used
            .external
            .map_or(0, |h| u64::from(h) + 1);
        let end = first + u64::from(self.window.external.min(MAX_RECEIVE_GAP));
        let mut taken: BTreeSet<&[u8]> = paid.iter().map(Vec::as_slice).collect();
        taken.extend(
            self.approvals
                .iter()
                .filter(|a| a.status.counted())
                .flat_map(|a| a.reserved.iter().map(Vec::as_slice)),
        );
        account
            .keys
            .iter()
            .filter(|k| k.chain == Chain::External && u64::from(k.index) < end)
            .filter(|k| !taken.contains(k.script.as_slice()))
            .collect()
    }

    /// The address [`State::give_out`] would give out next as a new one, without
    /// recording it: for a transfer to the owner's own wallet (§4.6), whose
    /// approval reserves it. `None` if none is left. It never falls back to an
    /// address given out before, which a payer may still use. `self` must
    /// already be [`State::settled`].
    pub fn fresh_receive<'a>(
        &self,
        account: &'a Account,
        paid: &[Bytes],
    ) -> Option<&'a DerivedKey> {
        let given: BTreeSet<&[u8]> = self.given_out.iter().map(Vec::as_slice).collect();
        self.receivable(account, paid)
            .into_iter()
            .filter(|k| !given.contains(k.script.as_slice()))
            .min_by_key(|k| k.index)
    }

    /// The address to show for the next incoming payment: the lowest external
    /// one with no known payment, no reservation by a counted approval (§5.3)
    /// and not given out before, inside the receive window in force and within
    /// [`MAX_RECEIVE_GAP`] of the highest index with a confirmed payment. If
    /// none is left, the oldest given-out one within the same limits that is
    /// neither paid nor reserved, or [`Error::NoReceiveAddress`].
    ///
    /// `account` holds the derived keys and the highest used indices; its
    /// window is ignored in favour of the state's. `paid` lists every script
    /// known to be paid, by a confirmed or an unconfirmed transaction. Both may
    /// be empty if the chain was never synced; the caller warns about that. A
    /// server that invents payments can only withhold addresses this way.
    pub fn give_out<S: Store>(
        &mut self,
        store: &mut S,
        account: &Account,
        paid: &[Bytes],
        clocks: Clocks,
    ) -> Result<Receive, Error<S::Error>> {
        let mut next = self.settled(clocks);
        let pick = |k: &DerivedKey, given_before| Receive {
            index: k.index,
            script: k.script.clone(),
            given_before,
        };
        if let Some(k) = next.fresh_receive(account, paid) {
            let r = pick(k, false);
            next.given_out.push(r.script.clone());
            self.commit(store, next)?;
            return Ok(r);
        }
        // Already in storage, so there is nothing to write.
        let free = next.receivable(account, paid);
        next.given_out
            .iter()
            .find_map(|s| free.iter().find(|k| k.script == *s))
            .map(|k| pick(k, true))
            .ok_or(Error::NoReceiveAddress)
    }
}
