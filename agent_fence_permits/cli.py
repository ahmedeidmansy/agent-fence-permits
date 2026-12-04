import argparse
import json
import os
import sys

from . import __version__, agents as A, core, hooks as H

DEFAULT_POLICY = "policy.yaml"
MANAGED_PATH = ".agent-fence-permits/managed.json"
LABEL = {"deny": "DENY", "ask": "ASK", "allow": "ALLOW", "default": "--"}

STARTER = """\
# agent-fence-permits policy: one file, native config for Claude Code, Cursor CLI, Codex CLI and Gemini CLI.
version: 1
extends: [recommended]      # secrets, destructive commands, self-protection (see `agent-fence-permits coverage`)
agents: [claude, cursor, codex, gemini]
hooks: false                # true: also install a pre-tool hook that catches `sudo sh -c ...` style bypasses
audit: false                # true: hooks log denied/asked calls to .agent-fence-permits/audit.jsonl
strict: false               # true: `generate` refuses if any rule cannot be enforced by a listed agent

rules:
  - deny: edit
    match: ["migrations/applied/"]
    reason: Applied migrations are never edited.
  - allow: command
    match: ["git status", "git diff", "git log", "ls", "npm test"]

# `agent-fence-permits test` checks these against the policy (what you intend), then shows
# what each agent's generated config really does with the same input.
tests:
  - read: .env
    expect: deny
  - read: src/app.py
    expect: default
  - edit: migrations/applied/001.sql
    expect: deny
  - command: git push --force origin main
    expect: deny
  - command: sudo sh -c 'git push --force'
    expect: deny
  - command: git push origin main
    expect: ask
  - command: cat .env
    expect: deny
  - command: git status
    expect: allow
"""


def die(msg, code=2):
    print("agent-fence-permits: " + msg, file=sys.stderr)
    sys.exit(code)


def load(args):
    path = args.policy
    if not os.path.exists(path):
        die("no policy file at %s (run `agent-fence-permits init`)" % path)
    try:
        pol = core.load_policy(path)
    except core.PolicyError as e:
        die(str(e))
    root = args.root or os.path.dirname(os.path.abspath(path))
    sel = getattr(args, "agent", None)
    if sel:
        bad = [a for a in sel if a not in core.AGENTS]
        if bad:
            die("unknown agent: %s (choose from %s)" % (", ".join(bad), ", ".join(core.AGENTS)))
        pol.agents = [a for a in pol.agents if a in sel] or sel
    return pol, root


def read_existing(root):
    files = {}
    for p in list(A.MANAGED_FILES.values()) + list(H.HOOK_FILES):
        full = os.path.join(root, p)
        if os.path.exists(full):
            with open(full, encoding="utf-8") as f:
                files[p] = f.read()
    managed = {}
    mp = os.path.join(root, MANAGED_PATH)
    if os.path.exists(mp):
        with open(mp, encoding="utf-8") as f:
            managed = json.load(f)
    return files, managed


def build(pol, root):
    existing, managed = read_existing(root)
    out_files, notes, new_managed = {}, [], dict(managed)
    for name in pol.agents:
        try:
            o = A.GENERATORS[name](pol, existing, managed)
        except core.PolicyError as e:
            die(str(e))
        out_files.update(o.files)
        notes += o.notes
        new_managed.update(o.managed)
    try:
        H.apply(pol, root, out_files, existing)
    except core.PolicyError as e:
        die(str(e))
    if pol.hooks:
        rules = {r.index: r for r in pol.rules}
        for n in notes:
            r = rules.get(n["rule"])
            if r and n["status"] == A.NOTE_NO and H.supports(n["agent"], r.kind, r.decision):
                n["status"], n["msg"] = A.NOTE_PARTIAL, "Enforced by the agent-fence-permits hook only (runs when the hook is trusted and starts)."
            elif r and n["status"] == A.NOTE_NO and H.shell_covered(n["agent"], r.kind):
                n["status"], n["msg"] = A.NOTE_PARTIAL, "No file-read tool rule; the hook blocks shell reads like `cat` only."
    return out_files, notes, new_managed, existing


def view_files(pol, root):
    """Config as it would exist after `generate` (used by test/explain/check)."""
    gen, notes, managed, existing = build(pol, root)
    merged = dict(existing)
    for k, v in gen.items():
        if v is None:
            merged.pop(k, None)
        else:
            merged[k] = v
    return merged, gen, notes, managed, existing


def classify(intent, native):
    if intent == native:
        return "ok"
    if intent == "default":
        return "extra"
    if intent == "allow" and native == "default":
        return "prompts"
    if core.STRICT[native] > core.STRICT[intent]:
        return "stricter"
    return "gap"


def matrix(pol, files, kind, target, root):
    intent, rules = core.decide(pol, kind, target, root)
    rows = []
    for a in pol.agents:
        nat = A.EVALUATORS[a](files, kind, target, root)
        via_hook = False
        if pol.hooks and H.supports(a, kind, intent) and core.STRICT[intent] > core.STRICT[nat]:
            nat, via_hook = intent, True
        st = classify(intent, nat)
        why = ""
        if st == "gap" and nat == "default":
            why = A.NOT_ENFORCED.get((a, kind)) or A.NOT_ENFORCED.get((a, intent)) or "no native rule matches this form"
        rows.append((a, nat, st, why, via_hook))
    return intent, rules, rows


def fmt_matrix(rows):
    parts = []
    for a, nat, st, _, hk in rows:
        mark = {"gap": " <-- GAP", "stricter": " (stricter)", "extra": " (extra)", "prompts": " (prompts)"}.get(st, "")
        parts.append("%-6s %s%s%s" % (a, LABEL[nat], " (hook)" if hk else "", mark))
    return parts


def cmd_init(args):
    if os.path.exists(args.policy) and not args.force:
        die("%s already exists (use --force to overwrite)" % args.policy)
    with open(args.policy, "w", encoding="utf-8") as f:
        f.write(STARTER)
    print("wrote %s. Next: agent-fence-permits test   then   agent-fence-permits generate" % args.policy)


def cmd_generate(args):
    pol, root = load(args)
    gen, notes, managed, existing = build(pol, root)
    unenforced = [n for n in notes if n["status"] == A.NOTE_NO]
    if (pol.strict or args.strict) and unenforced and not args.accept_unenforced:
        print("strict: refusing to write. These rules cannot be enforced by a listed agent:", file=sys.stderr)
        seen = set()
        for n in unenforced:
            if (n["agent"], n["rule"]) not in seen:
                seen.add((n["agent"], n["rule"]))
                print("  %-6s rule %s: %s" % (n["agent"], n["rule"], n["msg"]), file=sys.stderr)
        print("Fix: drop the agent from `agents:`, set `hooks: true`, or pass --accept-unenforced.", file=sys.stderr)
        sys.exit(1)
    dest = {}
    for p in gen:
        dest[p] = os.path.expanduser("~/.gemini/policies/agent-fence-permits.toml") if (p == A.GEMINI_FILE and args.gemini_user) \
            else os.path.join(root, p)
    for p, content in gen.items():
        full = dest[p]
        if content is None:
            if os.path.exists(full) and not args.dry_run:
                os.remove(full)
                print("removed  %s (no rules left for it)" % p)
            continue
        if args.dry_run:
            print("--- %s%s\n%s" % (p, " (would write)", content))
            continue
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(content)
        print("wrote    %s" % full)
    if not args.dry_run:
        mp = os.path.join(root, MANAGED_PATH)
        os.makedirs(os.path.dirname(mp), exist_ok=True)
        with open(mp, "w", encoding="utf-8") as f:
            json.dump(managed, f, indent=2)
            f.write("\n")
    problems = unenforced
    if problems:
        print("\nNot enforced by these agents (see `agent-fence-permits coverage` for the full picture):")
        seen = set()
        for n in problems:
            key = (n["agent"], n["msg"])
            if key not in seen:
                seen.add(key)
                print("  %-6s rule %s: %s" % (n["agent"], n["rule"], n["msg"]))
    if not args.gemini_user and A.GEMINI_FILE in gen and gen[A.GEMINI_FILE]:
        print("\nGemini CLI ignores workspace policies today. Run with --gemini-user to install to ~/.gemini/policies.")


def core_unsupported():
    return A.NOTE_NO


def cmd_explain(args):
    pol, root = load(args)
    files, *_ = view_files(pol, root)
    target = " ".join(args.target)
    intent, rules, rows = matrix(pol, files, args.kind, target, root)
    print("%s %s" % (args.kind, target))
    print("  policy  %s" % LABEL[intent] + ("   " + "; ".join(r.label() for r in rules) if rules else ""))
    for r in rules:
        if r.reason:
            print("          reason: " + r.reason)
    for a, nat, st, why, hk in rows:
        extra = {"gap": "  <-- GAP", "stricter": "  (stricter than policy)", "extra": "  (agent blocks more than policy says)",
                 "prompts": "  (agent will prompt)"}.get(st, "")
        print("  %-7s %s%s%s" % (a, LABEL[nat], " (via hook)" if hk else "", extra))
        if why:
            print("          why: " + why)


def cmd_test(args):
    pol, root = load(args)
    if not pol.tests:
        die("policy has no tests: section")
    files, *_ = view_files(pol, root)
    failed = gaps = 0
    for t in pol.tests:
        intent, rules, rows = matrix(pol, files, t["kind"], t["target"], root)
        ok = intent == t["expect"]
        failed += not ok
        print("%s  %s %s -> %s" % ("PASS" if ok else "FAIL", t["kind"], t["target"], LABEL[intent]))
        if not ok:
            print("      expected %s" % LABEL[t["expect"]])
        g = [r for r in rows if r[2] == "gap"]
        gaps += len(g)
        if args.verbose or g:
            print("      " + " | ".join(fmt_matrix(rows)))
    print("\n%d tests, %d failed. %d agent gaps (policy wants more than that agent's native config enforces)." %
          (len(pol.tests), failed, gaps))
    if failed:
        sys.exit(1)
    if gaps and args.strict:
        sys.exit(1)


def cmd_coverage(args):
    pol, root = load(args)
    files, gen, notes, *_ = view_files(pol, root)
    print("Per rule, per agent: what the generated native config enforces.\n")
    for r in pol.rules:
        print(r.label())
        for a in pol.agents:
            ns = [n for n in notes if n["agent"] == a and n["rule"] == r.index]
            if not ns:
                print("  %-7s full" % a)
                continue
            worst = A.NOTE_NO if any(n["status"] == A.NOTE_NO for n in ns) else A.NOTE_PARTIAL
            print("  %-7s %s: %s" % (a, "NOT ENFORCED" if worst == A.NOTE_NO else "partial", ns[0]["msg"]))
    print("\nNothing here is a sandbox. Native rules stop accidents; use the agent's sandbox for hard limits.")


def cmd_check(args):
    pol, root = load(args)
    files, gen, notes, managed, existing = view_files(pol, root)
    drift = []
    for p, content in gen.items():
        have = existing.get(p)
        if content is None:
            if have is not None:
                drift.append(p)
        elif have != content:
            drift.append(p)
    if drift:
        print("Out of date (run `agent-fence-permits generate`): " + ", ".join(drift))
        sys.exit(1)
    print("Generated configs match the policy.")


def cmd_hook(args):
    pol_path = args.policy
    root = args.root or os.path.dirname(os.path.abspath(pol_path))
    sys.exit(H.run(args.agent_name, lambda: core.load_policy(pol_path), root))


def cmd_log(args):
    pol, root = load(args)
    path = os.path.join(root, ".agent-fence-permits", "audit.jsonl")
    if not os.path.exists(path):
        die("no audit log yet (set `audit: true` and `hooks: true`)", 1)
    rows = [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]
    if args.deny:
        rows = [r for r in rows if r["decision"] == "deny"]
    for r in rows[-args.n:]:
        print("%s  %-6s %-4s %s" % (r["ts"], r["agent"], r["decision"].upper(), r["why"]))


_BROAD = {"Bash", "Bash(*)", "Read", "Edit", "Write", "Shell(*)", "Mcp(*:*)", "WebFetch(*)", "Read(*)", "Write(*)"}


def cmd_doctor(args):
    pol, root = load(args)
    files, gen, notes, managed, existing = view_files(pol, root)
    problems, warns = [], []
    for p, content in gen.items():
        if content is None:
            if existing.get(p) is not None:
                problems.append("%s should be removed (run generate)" % p)
        elif existing.get(p) != content:
            problems.append("%s is %s (run `agent-fence-permits generate`)" % (p, "missing" if p not in existing else "out of date"))
    if pol.hooks:
        for a in pol.agents:
            cfg = {"claude": H.CLAUDE_SETTINGS, "gemini": H.GEMINI_SETTINGS, "codex": H.CODEX_HOOKS, "cursor": H.CURSOR_HOOKS}[a]
            if "hook.py" not in (existing.get(cfg) or ""):
                problems.append("%s has no agent-fence-permits hook" % cfg)
        if not os.path.exists(sys.executable):
            problems.append("python path in hook commands does not exist")
        if "codex" in pol.agents:
            warns.append("Codex asks you to review and trust new hooks (`/hooks`) before they run.")
        warns.append("Hook commands contain absolute paths on this machine; run `agent-fence-permits generate` on each machine.")
    if "gemini" in pol.agents and not os.path.exists(os.path.expanduser("~/.gemini/policies/agent-fence-permits.toml")):
        warns.append("Gemini ignores .gemini/policies in the project. Install with `agent-fence-permits generate --gemini-user`.")
    for path, key in ((A.CLAUDE_FILE, "claude"), (A.CURSOR_FILE, "cursor")):
        try:
            perms = json.loads(existing.get(path) or "{}").get("permissions", {})
        except json.JSONDecodeError:
            problems.append("%s is not valid JSON" % path)
            continue
        broad = [e for e in perms.get("allow", []) if e in _BROAD]
        if broad:
            warns.append("%s allows everything for: %s (deny rules still win, but check these)" % (path, ", ".join(broad)))
        if perms.get("defaultMode") == "bypassPermissions":
            warns.append("%s sets defaultMode bypassPermissions: prompts (ask rules) are skipped." % path)
    failed = sum(1 for t in pol.tests if core.decide(pol, t["kind"], t["target"], root)[0] != t["expect"])
    if failed:
        problems.append("%d policy test(s) fail (run `agent-fence-permits test`)" % failed)
    for w in warns:
        print("warn  " + w)
    for pr in problems:
        print("FAIL  " + pr)
    if not problems:
        print("ok    %d rules, %d tests, %d agent(s)" % (len(pol.rules), len(pol.tests), len(pol.agents)))
    sys.exit(1 if problems else 0)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="agent-fence-permits", description="One policy file for every coding agent.")
    ap.add_argument("--version", action="version", version="agent-fence-permits " + __version__)
    ap.add_argument("-p", "--policy", default=DEFAULT_POLICY, help="policy file (default policy.yaml)")
    ap.add_argument("--root", help="project root (default: the policy file's folder)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="write a starter policy.yaml")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("generate", help="write native config for each agent")
    s.add_argument("--agent", action="append", help="limit to one agent (repeatable)")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--gemini-user", action="store_true", help="write the Gemini policy to ~/.gemini/policies")
    s.add_argument("--strict", action="store_true", help="refuse to write if any rule cannot be enforced")
    s.add_argument("--accept-unenforced", action="store_true", help="override strict")
    s.set_defaults(fn=cmd_generate)

    s = sub.add_parser("explain", help='what happens if an agent tries X, e.g. `agent-fence-permits explain read .env`')
    s.add_argument("kind", choices=core.KINDS)
    s.add_argument("target", nargs="+")
    s.add_argument("--agent", action="append")
    s.set_defaults(fn=cmd_explain)

    s = sub.add_parser("test", help="run the policy's tests and show per-agent gaps")
    s.add_argument("--strict", action="store_true", help="exit 1 on agent gaps, not just failed tests")
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("--agent", action="append")
    s.set_defaults(fn=cmd_test)

    s = sub.add_parser("coverage", help="per rule and agent: enforced, partial or not enforced")
    s.add_argument("--agent", action="append")
    s.set_defaults(fn=cmd_coverage)

    s = sub.add_parser("check", help="exit 1 if generated files are out of date (for CI)")
    s.add_argument("--agent", action="append")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("hook", help="(called by the agents) decide one tool call from stdin")
    s.add_argument("agent_name", choices=core.AGENTS)
    s.set_defaults(fn=cmd_hook)

    s = sub.add_parser("log", help="show the audit log written by hooks")
    s.add_argument("--deny", action="store_true")
    s.add_argument("-n", type=int, default=20)
    s.set_defaults(fn=cmd_log)

    s = sub.add_parser("doctor", help="check generated files, hooks and risky existing settings")
    s.set_defaults(fn=cmd_doctor)

    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
