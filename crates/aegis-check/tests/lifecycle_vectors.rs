//! Replays every state trace of
//! `lean/aegis-checker/AegisChecker/TraceVectors.lean` against [`State`], with a
//! store that fails when the trace says so. The expected outcomes and states are
//! hand-written in Lean, where `all_lifecycle_traces_pass` proves that the model
//! agrees with them.

mod support;

use aegis_check::state::{State, Store};
use support::lifecycle::{replay_state_traces, TraceStore};

#[derive(Default)]
struct Mem {
    failing: bool,
    written: Option<State>,
}

impl Store for Mem {
    type Error = &'static str;
    fn commit(&mut self, s: &State) -> Result<(), &'static str> {
        if self.failing {
            return Err("disk full");
        }
        self.written = Some(s.clone());
        Ok(())
    }
}

impl TraceStore for Mem {
    fn set_failing(&mut self, failing: bool) {
        self.failing = failing;
    }
    fn take_written(&mut self) -> Option<State> {
        self.written.take()
    }
}

#[test]
fn every_state_trace_replays() {
    let writes = replay_state_traces(&mut Mem::default());
    assert!(writes > 0);
}
