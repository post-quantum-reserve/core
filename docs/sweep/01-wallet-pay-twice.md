# Claims under review: wallet pay twice

This document states what existing code on main is meant to guarantee. It changes no code. It is only right if every claim below holds, so a claim that the code breaks is a defect of the change, and its anchor is the line of code that breaks it.

**Question:** Can a person who follows the wallet's own messages pay the same thing twice?

## Claims

1. Every command that signs or gives out a payment refuses or warns when a payment that could still go through would be paid again, and never tells the user that it is safe to pay anew when it is not.
2. `send --instead-of <file>` always makes a payment that cannot go through together with the old one.
3. No command takes out a waiting payment that the user did not name.
4. A signed payment is on disk, complete, before the node gets it, and a crash or a full disk at any point does not lose it silently.
5. A lying node cannot get more signed than the user was shown, nor a fee above the documented 100 times the lowest rate.

## Code that has to keep them

- `crates/wallet-online/src/lib.rs`
- `crates/wallet-online/src/main.rs`
- `crates/wallet-online/src/saved.rs`
- `crates/wallet/src/pay.rs`
- `crates/wallet/src/cli.rs`
- `crates/node-rpc/src/client.rs`
- `crates/devnet/tests/wallet.rs`

## Already known

These limits are documented and are no exception to report again: docs/wallet-format.md section 7 (a node can lie about the chain, and "Paid" is only as true as the node).
