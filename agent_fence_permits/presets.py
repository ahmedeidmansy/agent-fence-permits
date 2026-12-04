"""Built-in rule sets. `extends: [recommended]` in a policy pulls these in.
Presets only restrict (deny / ask). A preset can never grant an allow."""

RECOMMENDED = [
    {"deny": "read", "reason": "Secrets stay out of the model context.",
     "match": [".env", ".env.local", ".env.*.local", ".env.production", ".env.development",
               "secrets/", "*.pem", "*.key", "id_rsa*", "id_ed25519*", ".aws/credentials", ".netrc"]},
    {"deny": "edit", "reason": "Credentials are changed by people.",
     "match": [".env", ".env.local", ".env.*.local", ".env.production", "*.pem", "*.key", "id_rsa*", "id_ed25519*"]},
    {"deny": "edit", "reason": "The agent must not loosen its own guardrails.",
     "match": ["policy.yaml", "policy.json", ".agent-fence-permits/", ".claude/settings.json", ".claude/settings.local.json",
               ".cursor/cli.json", ".cursor/hooks.json", ".codex/", ".gemini/"]},
    {"deny": "command", "reason": "Cannot be undone.",
     "match": ["rm -rf /", "rm -rf ~", "rm -rf $HOME", "mkfs", "mkfs.*", "dd of=/dev/*",
               "git push --force", "git push -f", "git push --mirror", "git reset --hard origin*"]},
    {"deny": "command", "reason": "Only a person changes the guardrails.",
     "match": ["agent-fence-permits generate", "agent-fence-permits init"]},
    {"ask": "command", "reason": "Leaves the machine. A person approves.",
     "match": ["git push", "npm publish", "twine upload", "docker push", "terraform apply", "terraform destroy",
               "kubectl delete", "kubectl apply", "gh release create", "gh repo delete"]},
]

PRESETS = {"recommended": RECOMMENDED}
