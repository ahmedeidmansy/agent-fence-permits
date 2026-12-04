# agent-fence-permits

![demo](docs/demo.gif)

*Real output of `agent-fence-permits test` and `agent-fence-permits explain` on a fresh `agent-fence-permits init` policy with `hooks: true`, replayed as an animation (the typing is simulated, the output is not).*

> Status: 0.2.0, early. 35 unit and end-to-end tests pass. Not yet verified against live Claude Code, Cursor, Codex or Gemini sessions (see Limits). Similar tools exist (see the comparison below).

One policy file for **Claude Code, Cursor CLI, Codex CLI and Gemini CLI**.
It writes each agent's own permission config, optionally adds a pre-tool hook that catches the bypasses native rules miss, and tells you per agent, per case, what is and is not enforced.

Python 3.9+, standard library only. MIT. Local only: no network, no accounts, no daemon, no telemetry, no wizard.

## Quick start

```
pip install .                  # or run: python -m agent_fence_permits ...
agent-fence-permits init                  # policy.yaml: recommended rules + your own
agent-fence-permits test                  # what you intend, and per-agent gaps
agent-fence-permits generate              # write the native configs (and hooks if hooks: true)
agent-fence-permits generate --gemini-user   # Gemini only reads ~/.gemini/policies
agent-fence-permits doctor                # drift, missing hooks, risky existing settings
agent-fence-permits explain read .env     # "if the agent tries to read .env, what happens?"
```

Other commands: `check` (CI: fail if generated files drifted), `coverage` (rule x agent table), `log` (audit log), `hook` (called by the agents).

## The policy file

```yaml
version: 1
extends: [recommended]     # built-in: secrets, destructive commands, self-protection, ask before push/publish
agents: [claude, cursor, codex, gemini]
hooks: true                # also install the pre-tool hook (opt in)
audit: true                # hook logs denied/asked calls to .agent-fence-permits/audit.jsonl (audit: all logs everything)
strict: true               # generate refuses if a rule cannot be enforced by a listed agent

rules:
  - deny: edit             # deny | ask | allow  :  read | edit | command
    match: ["migrations/applied/"]       # paths use .gitignore rules
    reason: Applied migrations are never edited.
  - ask: command
    match: ["terraform apply"]           # leading words = prefix, flags can sit anywhere
  - allow: command
    match: ["git status", "npm test"]

tests:
  - command: sudo sh -c 'git push --force'
    expect: deny
```

Deny beats ask beats allow. The evaluator unwraps `sudo`, `env`, `timeout`, `sh -c`, `eval`, `$(...)`, `git -C x`, full binary paths, and also checks the files named by `cat`, `sed`, `>` and similar. Quoted text is not code.

## What it looks like

```
$ agent-fence-permits explain command "sudo sh -c 'git push --force'"
command sudo sh -c 'git push --force'
  policy  DENY   rule recommended.4 (deny command: rm -rf /, rm -rf ~, rm -rf $HOME, mkfs, mkfs.*, dd of=/dev/*, git push --force, git push -f, git push --mirror, git reset --hard origin*)
          reason: Cannot be undone.
  claude  DENY (via hook)
  cursor  DENY (via hook)
  codex   DENY (via hook)
  gemini  DENY (via hook)

$ agent-fence-permits explain read .env
read .env
  policy  DENY   rule recommended.1 (deny read: .env, .env.local, .env.*.local, .env.production, .env.development, secrets/, *.pem, *.key, id_rsa*, id_ed25519*, .aws/credentials, .netrc)
          reason: Secrets stay out of the model context.
  claude  DENY
  cursor  DENY
  codex   --  <-- GAP
          why: Codex rules cover shell commands only; no native file-read rule was verified.
  gemini  DENY

$ agent-fence-permits test
PASS  read .env -> DENY
      claude DENY | cursor DENY | codex  -- <-- GAP | gemini DENY
PASS  read src/app.py -> --
PASS  edit migrations/applied/001.sql -> DENY
PASS  command git push --force origin main -> DENY
PASS  command sudo sh -c 'git push --force' -> DENY
PASS  command git push origin main -> ASK
PASS  command cat .env -> DENY
PASS  command git status -> ALLOW

8 tests, 0 failed. 1 agent gaps (policy wants more than that agent's native config enforces).

$ agent-fence-permits doctor
warn  Codex asks you to review and trust new hooks (`/hooks`) before they run.
warn  Hook commands contain absolute paths on this machine; run `agent-fence-permits generate` on each machine.
warn  Gemini ignores .gemini/policies in the project. Install with `agent-fence-permits generate --gemini-user`.
ok    8 rules, 8 tests, 4 agent(s)
```

## What each agent gets

| | Claude Code | Cursor CLI | Codex CLI | Gemini CLI |
|---|---|---|---|---|
| Native file | `.claude/settings.json` | `.cursor/cli.json` | `.codex/rules/agent-fence-permits.rules` | `.gemini/policies/agent-fence-permits.toml` |
| command deny/ask/allow | yes | deny/allow | deny/ask | yes |
| read | `Read()` | `Read()` deny/allow | none (hook: shell reads) | `read_file` |
| edit | `Edit()` | `Write()` deny/allow | none (hook: `apply_patch`) | `write_file`, `replace` |
| Hook (`hooks: true`) | PreToolUse | beforeShellExecution, beforeReadFile | PreToolUse (Bash, apply_patch) | BeforeTool |
| Hook can ask? | yes | yes | no | no |

Hooks only restrict. They never answer "allow", so they cannot skip an agent's own prompt. They fail closed: unreadable input or a broken policy exits 2 (block). Details and sources: [docs/formats.md](docs/formats.md).

## What was merged from the others, and what was not

Compared on 4 Dec 2026 from their READMEs and docs, plus the agents' own hook docs. Their source code was not reviewed in full.

| From | Taken | Left out, and why |
|---|---|---|
| [polyfence](https://github.com/lance-lii/polyfence) | Shell-aware parsing, built-in `recommended` preset, self-protection rules (agent cannot edit its guardrails), inline policy tests, audit log, user layer that a project cannot loosen | Its trust command and 21-rule preset: more surface to maintain. No Cursor support there; agent-fence-permits has it. |
| [Tuff](https://tuffcli.dev/primitives/policies/) | Refuse rather than pretend: `strict: true`. Policy presets cannot grant allow. `check` for drift. Tracks which entries it owns so it never touches yours | Package manager and lockfile for policy packs: a different product. |
| [AI-Rulez](https://goldziher.github.io/ai-rulez/permissions/), [agnostic-ai](https://agnostic-ai.org/docs/spec-format/settings/) | One allow/ask/deny list into native configs | Their rule/instruction sync (CLAUDE.md, AGENTS.md): not permissions. |
| [agentperm](https://github.com/jacks0n/agentperm) | Whole-command shell parsing, layered policy | SQL policies, Kiro/OpenCode, a Rust/Swift/Python codebase. |
| [Belay](https://github.com/guilz-dev/belay), [HOL Guard](https://hol.org/guard/docs/guard/harness-support), [Prismor](https://www.prismor.dev/docs/prismor) | Audit log, `doctor`, hooks wired through each agent's native mechanism | Approval centers, accounts, 17 harness adapters, launcher shims, MCP proxies, secret cloaking, prompt-injection and LLM judging, feed auto-updates (needs network). All out of scope. HOL Guard documents Gemini as "no hooks"; Gemini's hook docs show `BeforeTool`, so agent-fence-permits uses it. |
| [AgentShield](https://github.com/affaan-m/agentshield/) | `doctor` flags risky existing settings (`Bash(*)` allow, `bypassPermissions`) | Full config and MCP vulnerability scanning. |
| [astward](https://github.com/vivelytech/astward), mcp-guard repos | Nothing | Secret/dependency/code scanning and MCP proxying are different problems. |

Flaws avoided: no network or account; no interactive wizard; no background updates; no LLM in the decision path; no hook that can grant "allow"; no silent failure (hook fails closed, unenforceable rules are listed, `strict` can refuse); never overwrites an unreadable settings file; never touches entries it does not own.

## Is it finished?

Within its scope, yes: one policy format (v1, frozen), four agents, generate, test, explain, hook, audit, doctor. [SCOPE.md](SCOPE.md) lists what is deliberately never going in. New agents and format changes will still need maintenance when the agents change their config formats. No tool is ever "done" while the targets keep moving.

## Limits

- Native rules are not a sandbox. Command rules match text; the hook narrows that gap but cannot see a script that opens a file itself. Use the agent's sandbox for hard limits.
- The agent evaluators in `agent_fence_permits/agents.py` follow the documented behaviour; they are not the agents. agent-fence-permits has not been run against the real agents yet; the hooks were tested by piping JSON into `agent-fence-permits hook`.
- Unverified items (Cursor `command:args` globs and path depth, Cursor `beforeReadFile` payload used only from the docs' field list, Gemini `&&` handling, Codex file deny) are listed in docs/formats.md.
- Hook commands contain absolute paths to this machine's Python, so run `generate` on each machine. Codex asks you to trust new hooks. Audit logs hold the command text (truncated to 200 characters); keep `.agent-fence-permits/` out of git.
- Gemini ignores `.gemini/policies` inside a project today; use `--gemini-user`.

## Related

[overlapwatch](https://github.com/ahmedeidmansy/overlapwatch) is a sibling tool by the same author. It warns while parallel coding agents in git worktrees edit the same code. agent-fence-permits limits what each agent may do; overlapwatch tells you when two of them collide.

## Tests

```
python -m unittest discover -s tests      # 35 tests
```
