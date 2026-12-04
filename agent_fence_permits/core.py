"""Policy model, path globbing, shell parsing and the "intent" evaluator.

The intent evaluator answers: what does the policy author want to happen?
It is deliberately smarter than any agent's native matcher (it unwraps
`sh -c`, `sudo`, `git -C x`, absolute binary paths...). The per-agent
evaluators in agents.py are deliberately literal. The difference between the
two is what `agent-fence-permits coverage` reports as a gap.
"""
import fnmatch
import json
import os
import posixpath
import re
import shlex

from . import yamlmini

DECISIONS = ("deny", "ask", "allow")
KINDS = ("read", "edit", "command")
AGENTS = ("claude", "cursor", "codex", "gemini")
STRICT = {"deny": 3, "ask": 2, "allow": 1, "default": 0}


class PolicyError(ValueError):
    pass


class Rule:
    def __init__(self, decision, kind, patterns, reason=None, index=0):
        self.decision, self.kind, self.patterns = decision, kind, patterns
        self.reason, self.index = reason, index

    def label(self):
        return "rule %s (%s %s: %s)" % (self.index, self.decision, self.kind, ", ".join(self.patterns))


class Policy:
    def __init__(self, rules, tests, agents, source="<memory>", hooks=False, audit=False, strict=False):
        self.rules, self.tests, self.agents, self.source = rules, tests, agents, source
        self.hooks, self.audit, self.strict = hooks, audit, strict

    def rules_for(self, kind, decision=None):
        return [r for r in self.rules if r.kind == kind and (decision is None or r.decision == decision)]


def load_policy(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    try:
        data = json.loads(text) if path.endswith(".json") else yamlmini.loads(text)
    except (yamlmini.YamlError, json.JSONDecodeError) as e:
        raise PolicyError("%s: %s" % (path, e))
    return parse_policy(data, path)


def parse_policy(data, source="<memory>"):
    if not isinstance(data, dict):
        raise PolicyError("policy must be a map")
    unknown = set(data) - {"version", "agents", "rules", "tests", "extends", "hooks", "audit", "strict"}
    if unknown:
        raise PolicyError("unknown top-level keys: %s" % ", ".join(sorted(unknown)))
    if data.get("version", 1) != 1:
        raise PolicyError("unsupported version %r (this agent-fence-permits reads version 1)" % data.get("version"))
    agents = data.get("agents") or list(AGENTS)
    if not isinstance(agents, list) or any(a not in AGENTS for a in agents):
        raise PolicyError("agents must be a list from: %s" % ", ".join(AGENTS))
    rules = []
    from .presets import PRESETS
    for name in data.get("extends") or []:
        if name not in PRESETS:
            raise PolicyError("unknown preset %r (available: %s)" % (name, ", ".join(sorted(PRESETS))))
        rules += _parse_rules(PRESETS[name], prefix=name + ".")
    rules += _parse_rules(data.get("rules") or [])
    for key in ("hooks", "strict"):
        if key in data and not isinstance(data[key], bool):
            raise PolicyError("%s must be true or false" % key)
    if data.get("audit", False) not in (True, False, "all"):
        raise PolicyError("audit must be true, false or all")
    tests = []
    for i, t in enumerate(data.get("tests") or [], 1):
        keys = [k for k in KINDS if k in t]
        if len(keys) != 1 or "expect" not in t:
            raise PolicyError("test %d: needs exactly one of read/edit/command and an expect" % i)
        if t["expect"] not in ("deny", "ask", "allow", "default"):
            raise PolicyError("test %d: expect must be deny, ask, allow or default" % i)
        tests.append({"kind": keys[0], "target": str(t[keys[0]]), "expect": t["expect"]})
    return Policy(rules, tests, agents, source, data.get("hooks", False), data.get("audit", False),
                  data.get("strict", False))


def _parse_rules(items, prefix=""):
    rules = []
    for i, r in enumerate(items, 1):
        if not isinstance(r, dict):
            raise PolicyError("rule %s: must be a map" % (prefix + str(i)))
        extra = set(r) - set(DECISIONS) - {"match", "reason"}
        if extra:
            raise PolicyError("rule %s: unknown keys: %s" % (prefix + str(i), ", ".join(sorted(extra))))
        given = [d for d in DECISIONS if d in r]
        if len(given) != 1:
            raise PolicyError("rule %s: use exactly one of deny / ask / allow" % (prefix + str(i)))
        dec = given[0]
        kind = r[dec]
        if kind not in KINDS:
            raise PolicyError("rule %s: %s must be one of %s (got %r)" % (prefix + str(i), dec, ", ".join(KINDS), kind))
        pats = r.get("match")
        if isinstance(pats, str):
            pats = [pats]
        if not pats or not all(isinstance(p, str) and p.strip() for p in pats):
            raise PolicyError("rule %s: match must be a non-empty list of strings" % (prefix + str(i)))
        if kind in ("read", "edit"):
            for p in pats:
                if p.startswith("~") or ".." in p.split("/"):
                    raise PolicyError("rule %s: path %r must stay inside the project (no ~ or ..)" % (prefix + str(i), p))
        else:
            for p in pats:
                try:
                    shlex.split(p)
                except ValueError as e:
                    raise PolicyError("rule %s: bad command %r: %s" % (prefix + str(i), p, e))
        rules.append(Rule(dec, kind, pats, r.get("reason"), "%s%d" % (prefix, i)))
    return rules


# ---------------------------------------------------------------- globbing

def _glob_fragment(pat):
    out, i = [], 0
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pat.startswith("/**", i) and i + 3 == len(pat):
            out.append("/.*")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


def is_anchored(pat):
    return pat.startswith("/") or "/" in pat.rstrip("/")


def glob_regex(pat, any_depth_prefix="(?:.*/)?"):
    """gitignore-style pattern -> regex source (matches a project-relative path)."""
    body = pat.strip()
    anchored = is_anchored(body)
    body = body.strip("/") if body.endswith("/") or body.startswith("/") else body
    frag = _glob_fragment(body)
    prefix = "" if anchored else any_depth_prefix
    return "^" + prefix + frag + "(?:/.*)?$"


def gitmatch(pat, path):
    return re.match(glob_regex(pat), path) is not None


def norm_path(path, root=None):
    p = path.strip()
    if root and os.path.isabs(p):
        rel = os.path.relpath(p, root)
        p = rel
    p = posixpath.normpath(p.replace("\\", "/"))
    return p[2:] if p.startswith("./") else p


# ------------------------------------------------------------- shell parsing

_OPS = {"&&", "||", ";", "|", "&", "|&", "(", ")", ";;", "\n"}
_REDIR = {">", ">>", ">|", "&>", "<", "<<", "<<<"}


def _lex(cmd):
    lx = shlex.shlex(cmd, posix=True, punctuation_chars=True)
    lx.whitespace_split = True
    lx.commenters = ""
    return list(lx)


def _expand_subst(cmd):
    prev = None
    while prev != cmd:
        prev = cmd
        cmd = re.sub(r"\$\(([^()]*)\)", r" ; \1 ; ", cmd)
        cmd = re.sub(r"`([^`]*)`", r" ; \1 ; ", cmd)
    return cmd


def split_simple(cmd, raw=False):
    """Split a command line into commands (token lists) plus redirect targets.
    Returns (commands, redirects). `raw` keeps $(...) unexpanded."""
    cmd = cmd.replace("\n", " ; ")
    if not raw:
        cmd = _expand_subst(cmd)
    try:
        toks = _lex(cmd)
    except ValueError:
        toks = cmd.split()
    cmds, cur, redirs, i = [], [], [], 0
    while i < len(toks):
        t = toks[i]
        if t in _OPS or set(t) <= set("&|;()") and t:
            if cur:
                cmds.append(cur)
            cur = []
        elif t in _REDIR or re.fullmatch(r"\d*>>?", t) or re.fullmatch(r"\d*>&\d*", t):
            if i + 1 < len(toks) and t != "<<" and not re.fullmatch(r"\d*>&\d*", t):
                if ">" in t:
                    redirs.append(toks[i + 1])
                i += 1
        else:
            cur.append(t)
        i += 1
    if cur:
        cmds.append(cur)
    return cmds, redirs


_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
_GIT_OPT_ARG = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"}


def _normalize(tokens, depth=0):
    """Return a list of normalized token lists for one command."""
    if not tokens or depth > 5:
        return []
    t = list(tokens)
    while t and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t[0]):
        t.pop(0)
    if not t:
        return []
    t[0] = posixpath.basename(t[0]) or t[0]
    head = t[0]
    if head in ("sudo", "doas"):
        i = 1
        while i < len(t) and t[i].startswith("-"):
            i += 2 if t[i] in ("-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T") else 1
        return _normalize(t[i:], depth + 1)
    if head == "env":
        i = 1
        while i < len(t) and (t[i].startswith("-") or "=" in t[i]):
            i += 1
        return _normalize(t[i:], depth + 1)
    if head in ("timeout", "nice", "ionice"):
        i = 1
        while i < len(t) and t[i].startswith("-"):
            i += 2 if t[i] in ("-n", "-s", "-k", "-c") else 1
        if head == "timeout" and i < len(t):
            i += 1
        return _normalize(t[i:], depth + 1)
    if head in ("nohup", "time", "command", "exec", "builtin", "stdbuf", "xargs", "setsid", "watch"):
        i = 1
        while i < len(t) and t[i].startswith("-"):
            i += 1
        return _normalize(t[i:], depth + 1)
    if head in _SHELLS:
        for j, a in enumerate(t[1:], 1):
            if re.fullmatch(r"-[a-z]*c[a-z]*", a) and j + 1 < len(t):
                return normalize_command(t[j + 1], depth + 1)
        return [t]
    if head == "eval":
        return normalize_command(" ".join(t[1:]), depth + 1)
    if head == "git":
        out, i = ["git"], 1
        while i < len(t) and t[i].startswith("-"):
            if t[i] in _GIT_OPT_ARG:
                i += 2
            elif t[i].split("=")[0] in _GIT_OPT_ARG or t[i] in ("--no-pager", "-P", "--bare", "--no-optional-locks"):
                i += 1
            else:
                break
        return [out + t[i:]]
    return [t]


def normalize_command(cmd, depth=0):
    cmds, _ = split_simple(cmd)
    out = []
    for c in cmds:
        out.extend(_normalize(c, depth))
    return out


_READERS = {"cat", "head", "tail", "less", "more", "bat", "nl", "tac", "strings", "xxd", "od", "grep", "rg",
            "egrep", "fgrep", "sed", "awk", "cp", "mv", "scp", "base64", "source", ".", "diff", "sort", "cut",
            "wc", "file", "stat", "open", "code", "vim", "vi", "nano", "emacs", "zip", "tar", "rsync", "curl"}
_EDITORS = {"rm", "touch", "truncate", "chmod", "chown", "tee", "mkdir", "rmdir", "ln", "shred", "dd"}


def command_targets(cmd):
    """Files a shell command appears to read or write (best effort)."""
    reads, writes = [], []
    cmds, redirs = split_simple(cmd)
    writes.extend(redirs)
    for c in cmds:
        for n in _normalize(c):
            head, args = n[0], [a for a in n[1:] if not a.startswith("-")]
            if head in _READERS:
                reads.extend(args)
            if head in _EDITORS:
                writes.extend(args)
            if head in ("cp", "mv") and args:
                writes.append(args[-1])
            if head == "sed" and any(a.startswith("-i") or a == "--in-place" for a in n[1:]):
                writes.extend(args)
    return reads, writes


# ----------------------------------------------------------- command matching

def _is_flag(tok):
    return tok.startswith("-") and len(tok) > 1


def split_rule(pattern):
    toks = shlex.split(pattern)
    return [t for t in toks if not _is_flag(t)], [t for t in toks if _is_flag(t)]


def rule_matches_tokens(pattern, tokens):
    """Policy-level command matching: leading words are a prefix, flags may sit anywhere."""
    words, flags = split_rule(pattern)
    if not words or not tokens:
        return False
    cwords = [t for t in tokens if not _is_flag(t)]
    if len(cwords) < len(words):
        return False
    if not all(fnmatch.fnmatchcase(cwords[i], words[i]) for i in range(len(words))):
        return False
    cflags = [t for t in tokens if _is_flag(t)]
    cshort = set("".join(f[1:] for f in cflags if not f.startswith("--")))
    for f in flags:
        if f.startswith("--"):
            if not any(fnmatch.fnmatchcase(c.split("=")[0], f) for c in cflags):
                return False
        elif len(f) > 2:
            if not set(f[1:]) <= cshort:
                return False
        else:
            if f[1:] not in cshort:
                return False
    return True


# ------------------------------------------------------------ intent decisions

def _pick(matches):
    if not matches:
        return "default", []
    best = max(matches, key=lambda r: STRICT[r.decision])
    top = [r for r in matches if r.decision == best.decision]
    return best.decision, top


def decide_path(policy, kind, path, root=None):
    p = norm_path(path, root)
    hits = [r for r in policy.rules_for(kind) if any(gitmatch(pt, p) for pt in r.patterns)]
    if kind == "edit":  # a read-deny also blocks writes in Claude; intent: only what the author wrote
        pass
    return _pick(hits)


def decide_command(policy, cmd, root=None):
    restrictive, allows = [], []
    norm = normalize_command(cmd)
    allowed_cmds = 0
    for toks in norm:
        got_allow = False
        for r in policy.rules_for("command"):
            if any(rule_matches_tokens(p, toks) for p in r.patterns):
                if r.decision == "allow":
                    allows.append(r)
                    got_allow = True
                else:
                    restrictive.append(r)
        allowed_cmds += got_allow
    reads, writes = command_targets(cmd)
    for path in reads:
        for r in policy.rules_for("read"):
            if r.decision != "allow" and any(gitmatch(pt, norm_path(path, root)) for pt in r.patterns):
                restrictive.append(r)
    for path in writes:
        for r in policy.rules_for("edit"):
            if r.decision != "allow" and any(gitmatch(pt, norm_path(path, root)) for pt in r.patterns):
                restrictive.append(r)
    if restrictive:
        return _pick(restrictive)
    if allows and allowed_cmds == len(norm):
        return _pick(allows)
    return "default", []


def decide(policy, kind, target, root=None):
    if kind == "command":
        return decide_command(policy, target, root)
    return decide_path(policy, kind, target, root)
