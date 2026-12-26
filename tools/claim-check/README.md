# Claim checker

Tells a person or an AI agent what backs a claim about this project: the rule, the Lean statement, the evidence, what is not proved, and a command that checks it without this tool. It reads files in this repository and does nothing else: no network, no keys, no other programs.

[`SKILL.md`](./SKILL.md) shows how to use it and how to read an answer. An agent that supports skills can load this folder as one.

## As an MCP server

For agents that cannot run commands. It has one read-only tool, `check_claim`, and runs on your own computer over standard input and output:

```json
{ "mcpServers": { "claim-check": { "command": "python3", "args": ["/path/to/core/tools/claim-check/mcp_server.py"] } } }
```

It supports MCP 2026-07-28 and the versions of 2025-06-18 and 2025-11-25.

## Where answers come from

| Part of an answer | Source |
| --- | --- |
| Rule | A quote from the specification or another document, listed in [`claims.json`](./claims.json) |
| Lean statement | The `*Spec.lean` or proof file itself |
| Whether it is proved, and the limits | [`lean/formalization.yaml`](../../lean/formalization.yaml) |
| Tested, measured or estimate | The tags in the evidence register, [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8, and the tests named in `claims.json`, which must exist |
| Whether consensus code may use it | [`lean/consensus-registry.yaml`](../../lean/consensus-registry.yaml) |

`claims.json` holds names, pointers and exact quotes. It also holds two choices made by hand: which tests belong to a claim, and for some claims a `caution` that narrows the answer. If a quote is no longer in its file exactly once, there is no answer, and the tests fail in CI.

**If your change made those tests fail:** read the new text, then update the quote in `claims.json`, or remove the claim if it no longer holds.

## What it cannot tell you

- It repeats what the files say. If the register is wrong, the answer is too. Only the commands in the answer check anything.
- A changed copy of the repository can hold a changed tool. Get your copy from a source you trust.
- A name must not say more than its evidence shows. Before you add one, ask whether a reader could take "proved" or "tested" for something wider or false. `NEVER_PROVED` in the tests lists names that must not be answered with "proved" or "tested".
- Names in `claims.json` must match exactly, apart from case and punctuation, and theorem ids exactly as written, so that a false variant of a claim never gets the answer of the true one.

Tests: `python3 -m unittest discover -s tools/claim-check -p 'test_*.py'`
