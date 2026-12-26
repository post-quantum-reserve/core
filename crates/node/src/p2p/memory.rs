//! Memory for frames that arrive (`docs/p2p-wire.md` §11, G4 and G5). It is reserved before it is
//! allocated, and a connection waits while there is none, so that TCP slows its peer.

use super::message::decoded_bytes_bound;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

/// Longest payload that counts as a small frame.
pub const SMALL_FRAME: usize = 65_536;
/// Payloads of small frames (G4). Every allowed connection can hold one at the same time.
pub const SMALL_FRAMES: usize = 8 << 20;
/// The three parts of G5, 64 MiB together: payloads of larger frames, the reserve for blocks at the
/// tip, and what frames of any size take while they are decoded and handled.
pub const LARGE_FRAMES: usize = 42 << 20;
pub const TIP_RESERVE: usize = 6 << 20;
pub const DECODED: usize = 16 << 20;

/// A fixed amount of memory that connections share. Who asks first is served first, so a stream of
/// small requests cannot keep a large one waiting.
#[derive(Debug)]
pub struct Pool {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Debug)]
struct State {
    free: usize,
    reserve: usize,
    waiting: VecDeque<u64>,
    counter: u64,
}

/// Memory taken from a [`Pool`]. It goes back when this is dropped.
#[derive(Debug)]
pub struct Permit {
    pool: Arc<Pool>,
    bytes: usize,
    from_reserve: bool,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = self.pool.lock();
        if self.from_reserve {
            state.reserve += self.bytes;
        } else {
            state.free += self.bytes;
        }
        self.pool.changed.notify_all();
    }
}

impl Pool {
    /// `reserve` comes on top of `bytes` and is only for urgent requests.
    pub fn new(bytes: usize, reserve: usize) -> Arc<Self> {
        Arc::new(Pool {
            state: Mutex::new(State {
                free: bytes,
                reserve,
                waiting: VecDeque::new(),
                counter: 0,
            }),
            changed: Condvar::new(),
        })
    }

    // The state is whole after every statement that can panic, so a poisoned lock is still good.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for `bytes`. `None` once `cancelled` says so, which is asked again after each
    /// [`Pool::wake`]. An urgent request uses the reserve when the rest is taken.
    pub fn take(
        self: &Arc<Self>,
        bytes: usize,
        urgent: bool,
        cancelled: impl Fn() -> bool,
    ) -> Option<Permit> {
        let mut state = self.lock();
        state.counter += 1;
        let ticket = state.counter;
        state.waiting.push_back(ticket);
        let permit = loop {
            if cancelled() {
                break None;
            }
            let from_reserve = if state.waiting.front() == Some(&ticket) && state.free >= bytes {
                state.free -= bytes;
                false
            } else if urgent && state.reserve >= bytes {
                state.reserve -= bytes;
                true
            } else {
                state = self
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            break Some(Permit {
                pool: self.clone(),
                bytes,
                from_reserve,
            });
        };
        state.waiting.retain(|t| *t != ticket);
        // The next in line may fit as well.
        self.changed.notify_all();
        permit
    }

    /// Lets every waiting call look at its `cancelled` again.
    pub fn wake(&self) {
        // With the lock, no call can be between its check and its wait.
        let _state = self.lock();
        self.changed.notify_all();
    }

    /// Bytes that nobody holds, the reserve included.
    pub fn free(&self) -> usize {
        let state = self.lock();
        state.free + state.reserve
    }
}

/// The memory of all connections for frames that arrive.
#[derive(Debug)]
pub struct Memory {
    small: Arc<Pool>,
    large: Arc<Pool>,
    decoded: Arc<Pool>,
}

impl Memory {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Memory {
            small: Pool::new(SMALL_FRAMES, 0),
            large: Pool::new(LARGE_FRAMES, TIP_RESERVE),
            decoded: Pool::new(DECODED, 0),
        }
    }

    /// Memory for a payload of this length. `at_tip` is for blocks at the tip.
    pub fn payload(
        &self,
        length: usize,
        at_tip: bool,
        cancelled: impl Fn() -> bool,
    ) -> Option<Permit> {
        let pool = if length <= SMALL_FRAME {
            &self.small
        } else {
            &self.large
        };
        pool.take(length, at_tip, cancelled)
    }

    /// Memory for decoding a payload of this length. Only this node's own work holds it, never a
    /// slow peer.
    pub fn decoded(&self, length: usize, cancelled: impl Fn() -> bool) -> Option<Permit> {
        self.decoded
            .take(decoded_bytes_bound(length), false, cancelled)
    }

    pub fn wake(&self) {
        [&self.small, &self.large, &self.decoded]
            .iter()
            .for_each(|p| p.wake());
    }

    /// Free bytes for small payloads, large payloads and decoding.
    pub fn free(&self) -> [usize; 3] {
        [&self.small, &self.large, &self.decoded].map(|p| p.free())
    }
}
