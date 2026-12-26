# continuon

Tells you, or an AI agent, what backs a claim about [Continuon](https://github.com/continuon-org/core): the rule, the Lean statement, how strong the evidence is, what is not proved, and a command that checks it without this tool.

```sh
continuon claims               # list the names
continuon claims supply-cap    # one claim, add --json for structured output
continuon mcp                  # the same as a local MCP server with one read-only tool
```

As an MCP server, for example with [uv](https://docs.astral.sh/uv/):

```json
{ "mcpServers": { "continuon": { "command": "uvx", "args": ["continuon", "mcp"] } } }
```

- It reads files that came with the package and nothing else. No network, no keys, no other programs.
- It ran no proof and no test. It repeats what the project's files said when the package was built. `continuon --version` names the commit. For the current state, use a copy of the repository.
- Continuon is before launch. No coin exists. Anyone who offers one, or asks for a key, is not the project.

Licence: MIT or Apache-2.0.
