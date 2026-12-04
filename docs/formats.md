# Native formats agent-fence-permits writes (checked against official docs, 4 Dec 2026)

| Agent | File written | Source |
|---|---|---|
| Claude Code | `.claude/settings.json`, `permissions.deny / ask / allow` with `Bash(...)`, `Read(...)`, `Edit(...)` | https://code.claude.com/docs/en/permissions |
| Cursor CLI | `.cursor/cli.json`, `permissions.allow / deny` with `Shell(...)`, `Read(...)`, `Write(...)` | https://cursor.com/docs/cli/reference/permissions |
| Codex CLI | `.codex/rules/agent-fence-permits.rules`, Starlark `prefix_rule(pattern, decision, justification, match)` | https://developers.openai.com/codex/rules |
| Gemini CLI | `.gemini/policies/agent-fence-permits.toml`, `[[rule]]` with `toolName`, `commandPrefix`, `argsPattern`, `decision`, `priority` | https://geminicli.com/docs/reference/policy-engine/ and https://geminicli.com/docs/reference/tools/ |

## Facts the generator depends on

- Claude: deny, then ask, then allow; first match wins. `Read(.env)` equals `Read(**/.env)`. A Read deny also blocks Edit/Write on that path. Bash rules match the command text as written (no `sh -c`, no `git -C`, no full binary paths).
- Cursor: only allow and deny; deny wins. `Shell(commandBase)`; `command:args` glob form shown by example only.
- Codex: decisions `allow`, `prompt`, `forbidden`; strictest wins. Exact argument-prefix match. Rules apply to commands run outside the sandbox. `allow` would skip the prompt, so agent-fence-permits never writes it. No native file read/edit rule was found, so those rules are reported as not enforced.
- Gemini: decisions `allow`, `deny`, `ask_user`; higher `priority` (0-999) wins. File tools are `read_file`, `write_file`, `replace` (arg `file_path`). The workspace policy folder is documented as currently non-functional, so the file must live in `~/.gemini/policies` (`agent-fence-permits generate --gemini-user`).

## Not verified

- Cursor `command:args` glob behaviour for argument patterns.
- Cursor path-glob depth rules (agent-fence-permits writes both `p` and `**/p`).
- Whether Gemini splits `a && b` before `commandPrefix` matching (agent-fence-permits assumes it does not).
- Whether Codex has a file-deny setting in config.toml (none found in the rules docs).
- The evaluators in `agent_fence_permits/agents.py` model the documented behaviour. They are not the agents.

## Hook formats (added in 0.2.0)

| Agent | File | Event | Input fields used | Output |
|---|---|---|---|---|
| Claude Code | `.claude/settings.json` `hooks.PreToolUse` | matcher `Bash|Read|Edit|Write|MultiEdit|NotebookEdit` | `tool_name`, `tool_input.command`, `tool_input.file_path` | `hookSpecificOutput.permissionDecision` deny/ask; exit 2 blocks. https://code.claude.com/docs/en/hooks |
| Gemini CLI | `.gemini/settings.json` `hooks.BeforeTool` | matcher regex of tool names | `tool_name`, `tool_input` | `{"decision":"deny","reason":...}`; only allow/deny exist. https://geminicli.com/docs/hooks/reference/ |
| Codex CLI | `.codex/hooks.json` `hooks.PreToolUse` | matcher `Bash|apply_patch` | `tool_input.command` (patch text for apply_patch) | `permissionDecision: deny`; `ask` is parsed but not supported, errors can let the tool run, hooks need `/hooks` trust. https://developers.openai.com/codex/hooks |
| Cursor | `.cursor/hooks.json` (`"version": 1`) | `beforeShellExecution`, `beforeReadFile` | `command`; `file_path` | `{"continue":true,"permission":"deny|ask|allow"}`; exit 2 blocks. https://cursor.com/docs/hooks |

Not verified: the exact stdin field names for Cursor `beforeShellExecution` beyond `command` (taken from the docs' example), whether Gemini project-level `.gemini/settings.json` hooks need trust, and real behaviour of any of these hooks (tested only by piping JSON into `agent-fence-permits hook`).
Cursor cannot block edits from hooks (`afterFileEdit` runs after), so edit rules for Cursor rely on `Write(...)` only.
