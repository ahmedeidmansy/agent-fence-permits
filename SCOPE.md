# Scope

agent-fence-permits does one thing: turn one permission policy into each coding agent's own config, optionally enforce it with that agent's pre-tool hook, and show where each agent falls short.

## Frozen

- Policy format version 1: `extends`, `agents`, `hooks`, `audit`, `strict`, `rules` (deny/ask/allow x read/edit/command), `tests`.
- Commands: init, generate, test, explain, coverage, check, doctor, log, hook.
- Targets: Claude Code, Cursor CLI, Codex CLI, Gemini CLI.

## Will not be added

- Network access, accounts, telemetry, or auto-updating rule feeds.
- Interactive wizards or approval UIs.
- Secret scanning, dependency scanning, prompt-injection detection, LLM judging.
- MCP proxying.
- A policy package registry.
- More than these four agents in this tool. A fifth agent is a new project or a fork.

## Will still change

- Native formats. When an agent changes its config, `docs/formats.md` and the generator change with it.
- Bug fixes in shell parsing.
