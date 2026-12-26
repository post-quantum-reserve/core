# Planted faults for the locked specs

Each list holds small wrong edits to one `*Spec.lean`, such as a dropped check or a limit that is off by one. [`scripts/spec_faults.py`](../../scripts/spec_faults.py) makes one edit at a time and checks whether an exported vector file or a proof no longer fits. An edit that nothing notices is a gap: a rule that could change without anyone seeing it.

```bash
python3 scripts/spec_faults.py --check      # the edits still fit the specs (runs in CI, no Lean)
python3 scripts/spec_faults.py ChainSpec    # plant every fault of one list
```

**When to run it:** when you change a spec, its proofs or its vectors. Run that spec's list and put the result in the PR. A new rule needs its own faults in the list. CI does not plant the faults.

- `edits`: pairs of old and new text. The old text must occur exactly once.
- `same_rule`: why the edited spec still accepts exactly the same things. Such a fault may survive, but if it changes a vector, the reason is wrong and it counts as a gap.

The results:

- **caught:** an exported vector changed.
- **only proofs broke** (`?`): a proof no longer builds. The statement can still be true, so find the one that became false. If there is none, the fault either changes nothing (add `same_rule`) or is a gap.
- **survives:** nothing noticed it. Without `same_rule` this is a gap.
- **unclear:** a build or an exporter timed out or was killed, which says nothing. It counts as a gap; run it again with a lower `-j`.

A list shows only the faults someone thought of.
