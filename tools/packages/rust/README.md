# continuon

The consensus rules of [Continuon](https://github.com/continuon-org/core) as a small Rust library: coin issuance, difficulty, timestamps, block and transaction encoding, Merkle trees, block weight and spending rules. No dependencies and no `unsafe` code.

```rust
use continuon::emission::{scheduled_supply_after, subsidy_at_height, MAX_SUPPLY_CAP};

assert_eq!(subsidy_at_height(0), 0); // genesis pays nothing
assert!(scheduled_supply_after(u64::MAX) < MAX_SUPPLY_CAP); // 21 million coins, never reached
```

**Early and unstable.** The rules are not frozen and there is no network and no coin yet. Anyone who offers one is not the project. Do not build anything that holds value on this version.

This is the crate `crates/core-types` of the repository under its public name. The repository holds its tests, the Lean 4 specifications they are compared with, and [what is proved and what is not](https://github.com/continuon-org/core/blob/main/ARCHITECTURE.md). The tests need files from there, so run them in the repository.

Licence: MIT or Apache-2.0.
