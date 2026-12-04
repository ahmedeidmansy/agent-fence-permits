"""Per-agent generators and literal evaluators.

Every generator writes the agent's own native config. Every evaluator reads
that generated config back and answers what the agent's matcher would do,
following the documented semantics (see docs/formats.md). Evaluators are
approximations of the agents, not the agents; where the docs are silent the
evaluator takes the literal reading and the README says so.
"""
import fnmatch
import json
import os
import re
import shlex

from . import core
from .core import STRICT

NOTE_OK, NOTE_PARTIAL, NOTE_NO = "ok", "partial", "unsupported"


class Output:
    def __init__(self):
        self.files, self.notes, self.managed = {}, [], {}

    def note(self, agent, rule, status, msg):
        self.notes.append({"agent": agent, "rule": rule.index if rule else None, "status": status, "msg": msg})


def _strictest(decisions):
    return max(decisions, key=lambda d: STRICT[d]) if decisions else "default"


def _cmd_parts(r_pattern):
    words, flags = core.split_rule(r_pattern)
    return words, flags


# ------------------------------------------------------------------ Claude

CLAUDE_FILE = ".claude/settings.json"


def _claude_path(p):
    if p.startswith("/") or p.startswith("~"):
        return p
    if p.endswith("/"):
        p = p.rstrip("/")
        return ("/" + p + "/**") if "/" in p else ("**/" + p + "/**")
    return "/" + p if "/" in p else p


def _claude_bash(pattern):
    words, flags = _cmd_parts(pattern)
    base = " ".join(words)
    if not flags:
        return ["Bash(%s *)" % base]
    out = ["Bash(%s *)" % " ".join(shlex.split(pattern))]
    for f in flags:
        out += ["Bash(%s %s *)" % (base, f), "Bash(%s * %s)" % (base, f), "Bash(%s * %s *)" % (base, f)]
    return out


def _merge_list(existing, old_managed, new):
    keep = [e for e in existing if e not in set(old_managed)]
    return keep + [n for n in new if n not in keep]


def _load_json(text, path):
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise core.PolicyError("%s is not valid JSON, refusing to overwrite it (%s)" % (path, e))


def gen_claude(policy, existing, managed):
    out = Output()
    lists = {"deny": [], "ask": [], "allow": []}
    for r in policy.rules:
        for p in r.patterns:
            if r.kind == "read":
                lists[r.decision].append("Read(%s)" % _claude_path(p))
            elif r.kind == "edit":
                lists[r.decision].append("Edit(%s)" % _claude_path(p))
            else:
                lists[r.decision] += _claude_bash(p)
        if r.kind == "command":
            out.note("claude", r, NOTE_PARTIAL, "Bash rules match the command text as written; "
                     "`sh -c`, `git -C x push` and full binary paths are not caught.")
        elif r.kind == "read":
            out.note("claude", r, NOTE_PARTIAL, "Read rules cover Claude's file tools and common shell readers (cat, sed), "
                     "not scripts that open the file themselves.")
        else:
            out.note("claude", r, NOTE_PARTIAL, "Edit rules cover Claude's edit tools and shell redirects, not scripts.")
        if r.reason:
            out.note("claude", r, NOTE_PARTIAL, "Claude settings have no reason field; the reason is not shown to the agent.")
    data = _load_json(existing.get(CLAUDE_FILE), CLAUDE_FILE)
    perms = data.setdefault("permissions", {})
    old = managed.get("claude", {})
    new_managed = {}
    for k in ("deny", "ask", "allow"):
        merged = _merge_list(perms.get(k, []), old.get(k, []), lists[k])
        if merged:
            perms[k] = merged
        elif k in perms:
            del perms[k]
        new_managed[k] = lists[k]
    out.files[CLAUDE_FILE] = json.dumps(data, indent=2) + "\n"
    out.managed["claude"] = new_managed
    return out


_CLAUDE_STRIP = {"timeout", "time", "nice", "nohup", "stdbuf", "command", "builtin"}
_CLAUDE_READERS = {"cat", "head", "tail", "less", "more", "sed", "grep", "rg"}


def _claude_tokens(tokens):
    t = list(tokens)
    while t and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t[0]):
        t.pop(0)
    while t and t[0] in _CLAUDE_STRIP:
        t.pop(0)
        while t and (t[0].startswith("-") or re.fullmatch(r"\d+[smhd]?", t[0])):
            t.pop(0)
    return t


def _claude_bash_re(p):
    if p.endswith(" *") and p.count("*") == 1:
        return re.compile("^" + re.escape(p[:-2]) + "(?: .*)?$", re.S)
    return re.compile("^" + ".*".join(re.escape(x) for x in p.split("*")) + "$", re.S)


def _entries(perms, tool):
    return {k: [e[len(tool) + 1:-1] for e in perms.get(k, []) if e.startswith(tool + "(") and e.endswith(")")]
            for k in ("deny", "ask", "allow")}


def eval_claude(files, kind, target, root=None):
    data = json.loads(files.get(CLAUDE_FILE) or "{}")
    perms = data.get("permissions", {})
    bash, read, edit = _entries(perms, "Bash"), _entries(perms, "Read"), _entries(perms, "Edit")

    def path_dec(entries, path):
        p = core.norm_path(path, root)
        return _strictest([d for d in ("deny", "ask", "allow") if any(core.gitmatch(x, p) for x in entries[d])])

    if kind == "read":
        return path_dec(read, target)
    if kind == "edit":
        e, r = path_dec(edit, target), path_dec(read, target)
        return _strictest([e] + ([r] if r == "deny" else []))
    cmds, redirs = core.split_simple(target)
    decs, allowed = [], 0
    for c in cmds:
        t = _claude_tokens(c)
        if not t:
            continue
        text = " ".join(shlex.quote(x) if re.search(r"\s", x) else x for x in t)
        per = [d for d in ("deny", "ask", "allow") if any(_claude_bash_re(x).match(text) for x in bash[d])]
        decs += [d for d in per if d != "allow"]
        allowed += "allow" in per
        if t[0] in _CLAUDE_READERS:
            for a in t[1:]:
                if not a.startswith("-"):
                    decs.append(path_dec(read, a) if path_dec(read, a) != "allow" else "default")
    for rd in redirs:
        d = path_dec(edit, rd)
        if d != "allow":
            decs.append(d)
    decs = [d for d in decs if d != "default"]
    if decs:
        return _strictest(decs)
    return "allow" if cmds and allowed == len(cmds) else "default"


# ------------------------------------------------------------------ Cursor

CURSOR_FILE = ".cursor/cli.json"


def _cursor_paths(p):
    p = p.rstrip("/") + "/**" if p.endswith("/") else p
    return [p] if (p.startswith("/") or "/" in p) else [p, "**/" + p]


def _cursor_shell(pattern):
    toks = shlex.split(pattern)
    words, rest = toks[0], toks[1:]
    words = [words]
    return "Shell(%s)" % words[0] if not rest else "Shell(%s:%s*)" % (words[0], " ".join(rest))


def gen_cursor(policy, existing, managed):
    out = Output()
    lists = {"deny": [], "allow": []}
    for r in policy.rules:
        if r.decision == "ask":
            out.note("cursor", r, NOTE_NO, "Cursor CLI permissions have only allow and deny. 'ask' is not written "
                     "(Cursor's default is to prompt for anything not allowed).")
            continue
        for p in r.patterns:
            if r.kind == "read":
                lists[r.decision] += ["Read(%s)" % x for x in _cursor_paths(p)]
            elif r.kind == "edit":
                lists[r.decision] += ["Write(%s)" % x for x in _cursor_paths(p)]
            else:
                lists[r.decision].append(_cursor_shell(p))
        if r.kind == "command":
            out.note("cursor", r, NOTE_PARTIAL, "Shell rules match on the first word; the `command:args` glob form "
                     "is documented only by example, so argument matching is unverified.")
        elif r.kind == "read":
            out.note("cursor", r, NOTE_PARTIAL, "Read rules cover Cursor's read tool, not `cat .env` in the shell.")
        else:
            out.note("cursor", r, NOTE_PARTIAL, "Write rules cover Cursor's write tool, not shell redirects.")
        if r.reason:
            out.note("cursor", r, NOTE_PARTIAL, "Cursor permissions have no reason field.")
    data = _load_json(existing.get(CURSOR_FILE), CURSOR_FILE)
    perms = data.setdefault("permissions", {})
    old = managed.get("cursor", {})
    new_managed = {}
    for k in ("deny", "allow"):
        merged = _merge_list(perms.get(k, []), old.get(k, []), lists[k])
        if merged:
            perms[k] = merged
        elif k in perms:
            del perms[k]
        new_managed[k] = lists[k]
    out.files[CURSOR_FILE] = json.dumps(data, indent=2) + "\n"
    out.managed["cursor"] = new_managed
    return out


def eval_cursor(files, kind, target, root=None):
    perms = json.loads(files.get(CURSOR_FILE) or "{}").get("permissions", {})
    read, write, shell = _entries(perms, "Read"), _entries(perms, "Write"), _entries(perms, "Shell")
    if kind in ("read", "edit"):
        ent = read if kind == "read" else write
        p = core.norm_path(target, root)
        return _strictest([d for d in ("deny", "allow") if any(core.gitmatch(x, p) for x in ent[d])])
    cmds, _ = core.split_simple(target, raw=True)
    decs, allowed = [], 0
    for c in cmds:
        base, args = c[0], " ".join(c[1:])
        got = set()
        for d in ("deny", "allow"):
            for pat in shell[d]:
                if ":" in pat:
                    b, a = pat.split(":", 1)
                    ok = fnmatch.fnmatchcase(base, b) and fnmatch.fnmatchcase(args, a)
                else:
                    ok = fnmatch.fnmatchcase(base, pat)
                if ok:
                    got.add(d)
        if "deny" in got:
            decs.append("deny")
        allowed += "allow" in got
    if decs:
        return "deny"
    return "allow" if cmds and allowed == len(cmds) else "default"


# ------------------------------------------------------------------- Codex

CODEX_FILE = ".codex/rules/agent-fence-permits.rules"
_CODEX_DEC = {"deny": "forbidden", "ask": "prompt"}


def gen_codex(policy, existing, managed):
    out = Output()
    blocks = ["# Generated by agent-fence-permits from %s. Do not edit; edit the policy and run `agent-fence-permits generate`." %
              os.path.basename(policy.source), ""]
    n = 0
    for r in policy.rules:
        if r.kind != "command":
            out.note("codex", r, NOTE_NO, "Codex rules only govern shell commands. There is no verified native "
                     "file read/edit rule, so '%s %s' is not enforced; use Codex's sandbox for file limits." %
                     (r.decision, r.kind))
            continue
        if r.decision == "allow":
            out.note("codex", r, NOTE_PARTIAL, "Skipped: a Codex `allow` rule runs the command outside the sandbox without "
                     "a prompt, which is wider than 'allow' means here.")
            continue
        for p in r.patterns:
            toks = shlex.split(p)
            if any("*" in t for t in toks):
                out.note("codex", r, NOTE_NO, "Skipped %r: Codex patterns are literal words, no wildcards." % p)
                continue
            parts = ["prefix_rule(", "    pattern = %s," % json.dumps(toks),
                     "    decision = %s," % json.dumps(_CODEX_DEC[r.decision])]
            if r.reason:
                parts.append("    justification = %s," % json.dumps(r.reason))
            parts += ["    match = [%s]," % json.dumps(" ".join(toks)), ")", ""]
            blocks += parts
            n += 1
        out.note("codex", r, NOTE_PARTIAL, "Codex matches an exact argument prefix: `git push origin --force` "
                 "is not caught by a rule written for `git push --force`. Rules apply to commands run outside the sandbox.")
    if n:
        out.files[CODEX_FILE] = "\n".join(blocks)
    else:
        out.files[CODEX_FILE] = None
    return out


def _codex_split(cmd):
    toks = core._lex(cmd)
    for t in toks:
        if re.search(r"[$*?`]", t) or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t) or t in (">", ">>", "<", "(", ")", "&"):
            return None
    cmds, cur = [], []
    for t in toks:
        if t in ("&&", "||", ";", "|"):
            cmds.append(cur)
            cur = []
        else:
            cur.append(t)
    cmds.append(cur)
    return [c for c in cmds if c]


def eval_codex(files, kind, target, root=None):
    text = files.get(CODEX_FILE)
    if kind != "command" or not text:
        return "default"
    rules = []
    for m in re.finditer(r"prefix_rule\(\s*pattern = (\[.*?\]),\s*decision = \"(\w+)\"", text, re.S):
        rules.append((json.loads(m.group(1)), m.group(2)))
    invocations = _codex_split(target)
    if invocations is None:
        invocations = [["bash", "-lc", target]]
    decs = []
    for argv in invocations:
        for pat, dec in rules:
            if argv[: len(pat)] == pat:
                decs.append({"forbidden": "deny", "prompt": "ask", "allow": "allow"}[dec])
    return _strictest(decs)


# ------------------------------------------------------------------ Gemini

GEMINI_FILE = ".gemini/policies/agent-fence-permits.toml"
_G_DEC = {"deny": "deny", "ask": "ask_user", "allow": "allow"}
_G_PRI = {"deny": 300, "ask": 200, "allow": 100}


def _gemini_path_regex(p):
    return glob_frag(p)


def glob_frag(p):
    body = p.strip("/") if (p.endswith("/") or p.startswith("/")) else p
    frag = core._glob_fragment(body)
    frag = frag.replace("[^/]*", "[^\"/]*").replace(".*", "[^\"]*").replace("[^/]", "[^\"/]")
    # Gemini may pass absolute or relative paths, so the project root is not known: allow any leading folders.
    return '(?:[^"]*/)?' + frag + '(?:/[^"]*)?'


def gen_gemini(policy, existing, managed, user_dir=False):
    out = Output()
    blocks = ["# Generated by agent-fence-permits from %s. Do not edit; edit the policy and run `agent-fence-permits generate`." %
              os.path.basename(policy.source),
              "# Gemini CLI loads policies from ~/.gemini/policies (user tier); the workspace tier is documented as",
              "# currently non-functional. Copy or link this file there (or use `agent-fence-permits generate --gemini-user`).", ""]
    n = 0
    for r in policy.rules:
        for p in r.patterns:
            blocks.append("[[rule]]")
            if r.kind == "command":
                toks = shlex.split(p)
                if any("*" in t for t in toks):
                    blocks.pop()
                    out.note("gemini", r, NOTE_NO, "Skipped %r: commandPrefix is literal text, no wildcards." % p)
                    continue
                blocks += ['toolName = "run_shell_command"', "commandPrefix = %s" % json.dumps(" ".join(toks))]
            elif r.kind == "read":
                blocks += ['toolName = "read_file"',
                           "argsPattern = %s" % json.dumps('"file_path":"' + glob_frag(p) + '"')]
            else:
                blocks += ['toolName = ["write_file", "replace"]',
                           "argsPattern = %s" % json.dumps('"file_path":"' + glob_frag(p) + '"')]
            blocks += ["decision = %s" % json.dumps(_G_DEC[r.decision]), "priority = %d" % _G_PRI[r.decision]]
            if r.reason and r.decision == "deny":
                blocks.append("denyMessage = %s" % json.dumps(r.reason))
            blocks.append("")
            n += 1
        if r.kind == "command":
            out.note("gemini", r, NOTE_PARTIAL, "commandPrefix matches the start of the command text; a command after "
                     "`&&`, inside `sh -c`, or with options before the subcommand is not documented as caught.")
        elif r.kind == "read":
            out.note("gemini", r, NOTE_PARTIAL, "Covers read_file only, not read_many_files (@file), grep, or `cat` in the shell.")
        else:
            out.note("gemini", r, NOTE_PARTIAL, "Covers write_file and replace, not shell redirects.")
    out.files[GEMINI_FILE] = "\n".join(blocks) if n else None
    return out


def _parse_gemini(text):
    rules, cur = [], None
    for line in text.splitlines():
        line = line.strip()
        if line == "[[rule]]":
            cur = {}
            rules.append(cur)
        elif cur is not None and "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            cur[k.strip()] = json.loads(v.strip())
    return rules


def eval_gemini(files, kind, target, root=None):
    text = files.get(GEMINI_FILE)
    if not text:
        return "default"
    rules = sorted(_parse_gemini(text), key=lambda r: -r.get("priority", 0))
    if kind == "command":
        tool, args = "run_shell_command", {"command": target}
    elif kind == "read":
        tool, args = "read_file", {"file_path": core.norm_path(target, root)}
    else:
        tool, args = "write_file", {"file_path": core.norm_path(target, root)}
    blob = json.dumps(args, separators=(",", ":"))
    for r in rules:
        names = r["toolName"] if isinstance(r["toolName"], list) else [r["toolName"]]
        if tool not in names:
            continue
        if "commandPrefix" in r and not args["command"].startswith(r["commandPrefix"]):
            continue
        if "argsPattern" in r and not re.search(r["argsPattern"], blob):
            continue
        return {"deny": "deny", "ask_user": "ask", "allow": "allow"}[r["decision"]]
    return "default"


# ---------------------------------------------------------------- registry

GENERATORS = {"claude": gen_claude, "cursor": gen_cursor, "codex": gen_codex, "gemini": gen_gemini}
EVALUATORS = {"claude": eval_claude, "cursor": eval_cursor, "codex": eval_codex, "gemini": eval_gemini}
MANAGED_FILES = {"claude": CLAUDE_FILE, "cursor": CURSOR_FILE, "codex": CODEX_FILE, "gemini": GEMINI_FILE}

# Static explanation shown when an agent's native config does nothing for a case.
NOT_ENFORCED = {
    ("codex", "read"): "Codex rules cover shell commands only; no native file-read rule was verified.",
    ("codex", "edit"): "Codex rules cover shell commands only; no native file-edit rule was verified.",
    ("cursor", "ask"): "Cursor permissions have no 'ask'.",
}
