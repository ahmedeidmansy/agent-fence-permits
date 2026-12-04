import json, os, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from agent_fence_permits import yamlmini, core, agents as A, cli

POLICY = """
version: 1
rules:
  - deny: read
    match: [".env", "secrets/"]
    reason: no secrets
  - deny: edit
    match: [".github/workflows/"]
  - deny: command
    match: ["git push --force", "git push -f"]
  - ask: command
    match: ["git push"]
  - allow: command
    match: ["git status"]
tests:
  - read: .env
    expect: deny
"""

def pol():
    return core.parse_policy(yamlmini.loads(POLICY), "policy.yaml")

def files_for(p):
    out = {}
    for n in p.agents:
        out.update({k: v for k, v in A.GENERATORS[n](p, {}, {}).files.items() if v})
    return out

class Yaml(unittest.TestCase):
    def test_basic(self):
        d = yamlmini.loads("a: 1\nb: [x, 'y z']\nc:\n  - k: v\n    n: true\n  - plain # c\n")
        self.assertEqual(d, {"a": 1, "b": ["x", "y z"], "c": [{"k": "v", "n": True}, "plain"]})
    def test_bad(self):
        with self.assertRaises(yamlmini.YamlError):
            yamlmini.loads("a: [1, 2")

class Validation(unittest.TestCase):
    def check(self, text):
        with self.assertRaises(core.PolicyError):
            core.parse_policy(yamlmini.loads(text))
    def test_errors(self):
        self.check("rules:\n  - deny: read\n    allow: read\n    match: [a]")
        self.check("rules:\n  - deny: fly\n    match: [a]")
        self.check("rules:\n  - deny: read\n    match: ['../x']")
        self.check("rules:\n  - deny: read\n    match: []")
        self.check("bogus: 1")
        self.check("version: 2")

class Globs(unittest.TestCase):
    def test_gitignore(self):
        self.assertTrue(core.gitmatch(".env", ".env"))
        self.assertTrue(core.gitmatch(".env", "app/.env"))
        self.assertFalse(core.gitmatch(".env", "app/.envrc"))
        self.assertTrue(core.gitmatch("secrets/", "secrets/a/b.txt"))
        self.assertFalse(core.gitmatch("/secrets/", "app/secrets/a"))
        self.assertTrue(core.gitmatch("*.pem", "a/b/key.pem"))
        self.assertTrue(core.gitmatch("src/**/*.py", "src/a/b.py"))

class Shell(unittest.TestCase):
    def n(self, c):
        return [" ".join(t) for t in core.normalize_command(c)]
    def test_unwrap(self):
        self.assertIn("git push -f", self.n("cd app && FOO=1 sudo bash -c 'git -C . push -f'"))
        self.assertIn("rm -rf /", self.n("/bin/rm -rf /"))
        self.assertIn("git push --force", self.n("echo $(git push --force)"))
    def test_quoted_text_is_not_code(self):
        self.assertNotIn("git push --force", self.n("git commit -m 'git push --force'"))

class Intent(unittest.TestCase):
    def test_precedence(self):
        p = pol()
        self.assertEqual(core.decide(p, "command", "git push origin main")[0], "ask")
        self.assertEqual(core.decide(p, "command", "git push --force origin main")[0], "deny")
        self.assertEqual(core.decide(p, "command", "git push origin main --force")[0], "deny")
        self.assertEqual(core.decide(p, "command", "git status")[0], "allow")
        self.assertEqual(core.decide(p, "command", "git status && rm x")[0], "default")
    def test_files_via_shell(self):
        p = pol()
        self.assertEqual(core.decide(p, "command", "cat .env")[0], "deny")
        self.assertEqual(core.decide(p, "command", "echo x > .github/workflows/ci.yml")[0], "deny")
        self.assertEqual(core.decide(p, "read", "./app/../.env")[0], "deny")

class Native(unittest.TestCase):
    def setUp(self):
        self.p = pol()
        self.f = files_for(self.p)
    def ev(self, a, k, t):
        return A.EVALUATORS[a](self.f, k, t)
    def test_claude_json(self):
        perms = json.loads(self.f[A.CLAUDE_FILE])["permissions"]
        self.assertIn("Read(.env)", perms["deny"])
        self.assertIn("Bash(git push *)", perms["ask"])
        self.assertIn("Edit(/.github/workflows/**)", perms["deny"])
    def test_all_agents_deny_env_read_where_supported(self):
        self.assertEqual(self.ev("claude", "read", ".env"), "deny")
        self.assertEqual(self.ev("cursor", "read", "sub/.env"), "deny")
        self.assertEqual(self.ev("gemini", "read", "/repo/.env"), "deny")
        self.assertEqual(self.ev("codex", "read", ".env"), "default")
    def test_force_push_everywhere(self):
        for a in core.AGENTS:
            self.assertEqual(self.ev(a, "command", "git push --force origin main"), "deny", a)
    def test_ask_mapping(self):
        self.assertEqual(self.ev("claude", "command", "git push origin main"), "ask")
        self.assertEqual(self.ev("codex", "command", "git push origin main"), "ask")
        self.assertEqual(self.ev("gemini", "command", "git push origin main"), "ask")
        self.assertEqual(self.ev("cursor", "command", "git push origin main"), "default")
    def test_wrapped_command_is_a_gap(self):
        cmd = "sudo sh -c 'git push --force'"
        self.assertEqual(core.decide(self.p, "command", cmd)[0], "deny")
        for a in ("claude", "cursor", "codex", "gemini"):
            self.assertEqual(self.ev(a, "command", cmd), "default", a)
    def test_codex_never_writes_allow(self):
        self.assertNotIn("allow", self.f[A.CODEX_FILE].replace("allow_", ""))
    def test_codex_compound_split(self):
        self.assertEqual(self.ev("codex", "command", "ls && git push --force"), "deny")
        self.assertEqual(self.ev("codex", "command", "FOO=1 git push --force"), "default")

class Classify(unittest.TestCase):
    def test(self):
        self.assertEqual(cli.classify("deny", "default"), "gap")
        self.assertEqual(cli.classify("ask", "deny"), "stricter")
        self.assertEqual(cli.classify("allow", "default"), "prompts")
        self.assertEqual(cli.classify("deny", "deny"), "ok")

class EndToEnd(unittest.TestCase):
    def run_cli(self, d, *args):
        return subprocess.run([sys.executable, "-m", "agent_fence_permits", "-p", os.path.join(d, "policy.yaml"), *args],
                              capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
    def test_flow(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "policy.yaml"), "w").write(POLICY)
            os.makedirs(os.path.join(d, ".claude"))
            open(os.path.join(d, ".claude", "settings.json"), "w").write(
                json.dumps({"model": "x", "permissions": {"allow": ["Bash(ls *)"], "deny": ["Read(mine)"]}}))
            r = self.run_cli(d, "generate"); self.assertEqual(r.returncode, 0, r.stderr)
            s = json.load(open(os.path.join(d, ".claude", "settings.json")))
            self.assertEqual(s["model"], "x")
            self.assertIn("Read(mine)", s["permissions"]["deny"])
            self.assertIn("Read(.env)", s["permissions"]["deny"])
            self.assertEqual(self.run_cli(d, "check").returncode, 0)
            # idempotent
            self.run_cli(d, "generate")
            s2 = json.load(open(os.path.join(d, ".claude", "settings.json")))
            self.assertEqual(s, s2)
            # removing a rule removes only our entries
            open(os.path.join(d, "policy.yaml"), "w").write(POLICY.replace('[".env", "secrets/"]', '["secrets/"]'))
            self.assertEqual(self.run_cli(d, "check").returncode, 1)
            self.run_cli(d, "generate")
            s3 = json.load(open(os.path.join(d, ".claude", "settings.json")))
            self.assertNotIn("Read(.env)", s3["permissions"]["deny"])
            self.assertIn("Read(mine)", s3["permissions"]["deny"])
            r = self.run_cli(d, "explain", "read", ".env")
            self.assertIn("claude", r.stdout)
    def test_failing_test_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "policy.yaml"), "w").write(POLICY.replace("expect: deny", "expect: allow"))
            self.assertEqual(self.run_cli(d, "test").returncode, 1)
    def test_broken_json_not_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "policy.yaml"), "w").write(POLICY)
            os.makedirs(os.path.join(d, ".claude"))
            open(os.path.join(d, ".claude", "settings.json"), "w").write("{not json")
            self.assertNotEqual(self.run_cli(d, "generate").returncode, 0)
            self.assertEqual(open(os.path.join(d, ".claude", "settings.json")).read(), "{not json")

if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------- v0.2 additions
import io
from agent_fence_permits import hooks as H, presets


def run_hook(agent, payload, policy_path, root, env=None):
    old = os.environ.copy()
    if env:
        os.environ.update(env)
    try:
        err = io.StringIO()
        old_err, sys.stderr = sys.stderr, err
        out = io.StringIO()
        old_out, sys.stdout = sys.stdout, out
        try:
            code = H.run(agent, lambda: core.load_policy(policy_path), root,
                         stdin=io.StringIO(payload if isinstance(payload, str) else json.dumps(payload)))
        finally:
            sys.stdout, sys.stderr = old_out, old_err
        return code, out.getvalue(), err.getvalue()
    finally:
        os.environ.clear(); os.environ.update(old)


HOOK_POLICY = "version: 1\nextends: [recommended]\nhooks: true\naudit: true\nrules:\n  - allow: command\n    match: [ls]\n"


class Presets(unittest.TestCase):
    def test_recommended_loads_and_only_restricts(self):
        self.assertTrue(all("allow" not in r for r in presets.RECOMMENDED))
        p = core.parse_policy(yamlmini.loads("extends: [recommended]"))
        self.assertEqual(core.decide(p, "read", ".env")[0], "deny")
        self.assertEqual(core.decide(p, "edit", ".claude/settings.json")[0], "deny")
        self.assertEqual(core.decide(p, "command", "git push origin main")[0], "ask")
        self.assertEqual(core.decide(p, "command", "agent-fence-permits generate")[0], "deny")
    def test_unknown_preset(self):
        with self.assertRaises(core.PolicyError):
            core.parse_policy({"extends": ["nope"]})
    def test_project_allow_cannot_loosen_preset(self):
        p = core.parse_policy({"extends": ["recommended"], "rules": [{"allow": "read", "match": [".env"]}]})
        self.assertEqual(core.decide(p, "read", ".env")[0], "deny")


class HookRuntime(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.pp = os.path.join(self.d, "policy.yaml")
        with open(self.pp, "w") as f:
            f.write(HOOK_POLICY)
    def test_claude(self):
        c, out, _ = run_hook("claude", {"tool_name": "Bash", "tool_input": {"command": "sudo sh -c 'git push --force'"}}, self.pp, self.d)
        self.assertEqual(c, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        c, out, _ = run_hook("claude", {"tool_name": "Read", "tool_input": {"file_path": os.path.join(self.d, ".env")}}, self.pp, self.d)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        c, out, _ = run_hook("claude", {"tool_name": "Bash", "tool_input": {"command": "git push origin main"}}, self.pp, self.d)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "ask")
    def test_never_emits_allow(self):
        for agent, pl in (("claude", {"tool_name": "Bash", "tool_input": {"command": "ls"}}),
                          ("gemini", {"tool_name": "run_shell_command", "tool_input": {"command": "ls"}}),
                          ("codex", {"tool_name": "Bash", "tool_input": {"command": "ls"}})):
            c, out, _ = run_hook(agent, pl, self.pp, self.d)
            self.assertEqual((c, out), (0, ""), agent)
    def test_gemini_and_codex(self):
        c, out, _ = run_hook("gemini", {"tool_name": "run_shell_command", "tool_input": {"command": "cd x && git -C . push -f"}}, self.pp, self.d)
        self.assertEqual(json.loads(out)["decision"], "deny")
        patch = "*** Begin Patch\n*** Update File: .env\n@@\n-a\n+b\n*** End Patch"
        c, out, _ = run_hook("codex", {"tool_name": "apply_patch", "tool_input": {"command": patch}}, self.pp, self.d)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        c, out, _ = run_hook("codex", {"tool_name": "Bash", "tool_input": {"command": "cat .env"}}, self.pp, self.d)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
    def test_gemini_and_codex_cannot_ask(self):
        for agent, tool in (("gemini", "run_shell_command"), ("codex", "Bash")):
            c, out, _ = run_hook(agent, {"tool_name": tool, "tool_input": {"command": "git push origin main"}}, self.pp, self.d)
            self.assertEqual(out, "", agent)
    def test_cursor(self):
        c, out, _ = run_hook("cursor", {"command": "/usr/bin/git push origin main"}, self.pp, self.d)
        self.assertEqual(json.loads(out)["permission"], "ask")
        c, out, _ = run_hook("cursor", {"file_path": os.path.join(self.d, "id_rsa")}, self.pp, self.d)
        self.assertEqual(json.loads(out)["permission"], "deny")
    def test_fail_closed(self):
        self.assertEqual(run_hook("claude", "not json", self.pp, self.d)[0], 2)
        self.assertEqual(run_hook("claude", {}, os.path.join(self.d, "missing.yaml"), self.d)[0], 2)
    def test_audit_log_only_deny_and_ask(self):
        run_hook("claude", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, self.pp, self.d)
        self.assertFalse(os.path.exists(os.path.join(self.d, ".agent-fence-permits", "audit.jsonl")))
        run_hook("claude", {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}, self.pp, self.d)
        rows = [json.loads(x) for x in open(os.path.join(self.d, ".agent-fence-permits", "audit.jsonl"))]
        self.assertEqual(rows[0]["decision"], "deny")
    def test_user_layer_tightens(self):
        up = os.path.join(self.d, "user.yaml")
        with open(up, "w") as f:
            f.write("rules:\n  - deny: command\n    match: [ls]\n")
        c, out, _ = run_hook("claude", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, self.pp, self.d,
                             env={"AGENT_FENCE_PERMITS_USER_POLICY": up})
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")


class HookInstall(unittest.TestCase):
    def cli(self, d, *a):
        return subprocess.run([sys.executable, "-m", "agent_fence_permits", "-p", os.path.join(d, "policy.yaml"), *a],
                              capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
    def test_install_merge_and_remove(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "policy.yaml"), "w") as f:
                f.write(HOOK_POLICY)
            os.makedirs(os.path.join(d, ".claude"))
            mine = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "mine.sh"}]}]}}
            with open(os.path.join(d, ".claude", "settings.json"), "w") as f:
                json.dump(mine, f)
            r = self.cli(d, "generate"); self.assertEqual(r.returncode, 0, r.stderr)
            s = json.load(open(os.path.join(d, ".claude", "settings.json")))
            self.assertEqual(len(s["hooks"]["PreToolUse"]), 2)
            self.assertIn("mine.sh", json.dumps(s))
            for p, key in ((".gemini/settings.json", "BeforeTool"), (".codex/hooks.json", "PreToolUse"),
                           (".cursor/hooks.json", "beforeShellExecution")):
                self.assertIn(key, json.load(open(os.path.join(d, p)))["hooks"], p)
            self.assertTrue(os.path.exists(os.path.join(d, ".agent-fence-permits", "hook.py")))
            self.cli(d, "generate")  # idempotent
            s2 = json.load(open(os.path.join(d, ".claude", "settings.json")))
            self.assertEqual(len(s2["hooks"]["PreToolUse"]), 2)
            self.assertEqual(self.cli(d, "check").returncode, 0)
            self.assertEqual(self.cli(d, "doctor").returncode, 0, self.cli(d, "doctor").stdout)
            # the installed hook script really runs
            p = subprocess.run([sys.executable, os.path.join(d, ".agent-fence-permits", "hook.py"), "claude"],
                               input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}),
                               capture_output=True, text=True)
            self.assertEqual(json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
            # turn hooks off: only ours disappear
            with open(os.path.join(d, "policy.yaml"), "w") as f:
                f.write(HOOK_POLICY.replace("hooks: true", "hooks: false"))
            self.cli(d, "generate")
            s3 = json.load(open(os.path.join(d, ".claude", "settings.json")))
            self.assertEqual(len(s3["hooks"]["PreToolUse"]), 1)
            self.assertIn("mine.sh", json.dumps(s3))
            self.assertFalse(os.path.exists(os.path.join(d, ".agent-fence-permits", "hook.py")))
    def test_hooks_off_creates_no_hook_files(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "policy.yaml"), "w") as f:
                f.write("extends: [recommended]\n")
            self.assertEqual(self.cli(d, "generate").returncode, 0)
            for p in (".gemini/settings.json", ".codex/hooks.json", ".cursor/hooks.json", ".agent-fence-permits/hook.py"):
                self.assertFalse(os.path.exists(os.path.join(d, p)), p)
    def test_strict_refuses_then_hooks_fix_it(self):
        with tempfile.TemporaryDirectory() as d:
            body = "extends: [recommended]\nstrict: true\n"
            with open(os.path.join(d, "policy.yaml"), "w") as f:
                f.write(body)
            r = self.cli(d, "generate")
            self.assertEqual(r.returncode, 1)
            self.assertFalse(os.path.exists(os.path.join(d, ".claude")))
            self.assertEqual(self.cli(d, "generate", "--accept-unenforced").returncode, 0)
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "policy.yaml"), "w") as f:
                f.write(body + "hooks: true\n")
            r = self.cli(d, "generate")
            self.assertEqual(r.returncode, 0, r.stderr)
    def test_hook_closes_wrapper_gap_in_matrix(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "policy.yaml"), "w") as f:
                f.write("extends: [recommended]\nhooks: true\n")
            r = self.cli(d, "explain", "command", "sudo sh -c 'git push --force'")
            self.assertNotIn("GAP", r.stdout, r.stdout)
            self.assertIn("via hook", r.stdout)
    def test_doctor_flags_problems(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "policy.yaml"), "w") as f:
                f.write("extends: [recommended]\n")
            os.makedirs(os.path.join(d, ".claude"))
            with open(os.path.join(d, ".claude", "settings.json"), "w") as f:
                json.dump({"permissions": {"allow": ["Bash(*)"], "defaultMode": "bypassPermissions"}}, f)
            r = self.cli(d, "doctor")
            self.assertEqual(r.returncode, 1)  # not generated yet
            self.assertIn("Bash(*)", r.stdout)
            self.assertIn("bypassPermissions", r.stdout)
