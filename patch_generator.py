"""
ACHF - Patch Generator
LLM-assisted generation of remediation patches for SSH vulnerabilities.
Implements multi-agent validation (generator + reviewer pattern).
"""

import json
import os
import sys
from datetime import datetime, timezone
from typing import Optional

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

from core.safety_filter import SafetyFilter

try:
    import anthropic
    HAS_ANTHROPIC = True
except ImportError:
    HAS_ANTHROPIC = False


GENERATOR_PROMPT = """You are a senior Linux systems engineer. Generate a bash remediation script to fix the following SSH configuration vulnerabilities.

Requirements:
- The script must be idempotent (safe to run multiple times)
- Create a backup of the original config before modifying
- Only modify the specific parameters that need fixing
- Use sed for in-place editing
- Include comments explaining each change
- The script should work on Ubuntu/Debian systems
- Target file: /etc/ssh/sshd_config
- Do NOT restart sshd (that will be done separately after validation)

Vulnerabilities to fix:
{vulnerabilities}

Current configuration excerpt:
```
{config}
```

Output ONLY the bash script, no explanations before or after. Start with #!/bin/bash"""


REVIEWER_PROMPT = """You are a cybersecurity auditor reviewing a remediation patch for SSH configuration.

Review this patch for:
1. Safety: Does it contain any dangerous commands?
2. Correctness: Does it properly fix the listed vulnerabilities?
3. Completeness: Does it address all listed issues?
4. Idempotency: Is it safe to run multiple times?
5. Scope: Does it only modify expected files?

Patch to review:
```bash
{patch}
```

Vulnerabilities it should fix:
{vulnerabilities}

Respond in JSON only:
{{
    "approved": true/false,
    "safety_score": 0-10,
    "correctness_score": 0-10,
    "issues": ["list of issues found"],
    "suggestions": ["improvement suggestions"],
    "summary": "brief review summary"
}}"""


class PatchGenerator:
    """Generates and validates SSH hardening patches using LLM."""

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.client = None
        if HAS_ANTHROPIC and self.api_key:
            self.client = anthropic.Anthropic(api_key=self.api_key)
        self.safety_filter = SafetyFilter()
        self.patches_dir = os.path.join(PROJECT_DIR, "data", "patches")
        os.makedirs(self.patches_dir, exist_ok=True)

    def generate_patch(self, violations: list, config_content: str = "") -> dict:
        """Generate a remediation patch for given violations."""
        if self.client:
            return self._llm_generate(violations, config_content)
        else:
            return self._template_generate(violations)

    def _llm_generate(self, violations: list, config_content: str) -> dict:
        """Generate patch using LLM."""
        vuln_text = json.dumps(violations, indent=2)
        prompt = GENERATOR_PROMPT.format(
            vulnerabilities=vuln_text,
            config=config_content or "# Config not provided",
        )

        try:
            response = self.client.messages.create(
                model="claude-sonnet-4-20250514",
                max_tokens=2000,
                messages=[{"role": "user", "content": prompt}],
            )
            patch_content = response.content[0].text.strip()

            # Safety check
            safety_result = self.safety_filter.validate_ssh_patch(patch_content)

            if not safety_result.is_safe:
                return {
                    "status": "blocked",
                    "reason": "Safety filter blocked the generated patch",
                    "safety_result": safety_result.to_dict(),
                    "raw_patch": patch_content,
                }

            # Multi-agent review
            review = self._review_patch(patch_content, violations)

            # Save patch
            patch_id = f"PATCH-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
            patch_file = os.path.join(self.patches_dir, f"{patch_id}.sh")
            with open(patch_file, "w") as f:
                f.write(patch_content)

            # Save metadata
            meta_file = os.path.join(self.patches_dir, f"{patch_id}.json")
            metadata = {
                "patch_id": patch_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "violations_addressed": [v.get("rule_id", "unknown") for v in violations],
                "generation_method": "llm",
                "safety_check": safety_result.to_dict(),
                "review": review,
                "patch_file": patch_file,
                "applied": False,
                "validated": False,
            }
            with open(meta_file, "w") as f:
                json.dump(metadata, f, indent=2)

            return {
                "status": "generated",
                "patch_id": patch_id,
                "patch_content": patch_content,
                "patch_file": patch_file,
                "safety_check": safety_result.to_dict(),
                "review": review,
            }

        except Exception as e:
            return {
                "status": "error",
                "error": str(e),
                "fallback": self._template_generate(violations),
            }

    def _review_patch(self, patch_content: str, violations: list) -> dict:
        """Multi-agent review: second LLM call reviews the patch."""
        if not self.client:
            return {"approved": True, "summary": "No LLM available - skipping review"}

        try:
            prompt = REVIEWER_PROMPT.format(
                patch=patch_content,
                vulnerabilities=json.dumps(violations, indent=2),
            )

            response = self.client.messages.create(
                model="claude-sonnet-4-20250514",
                max_tokens=1000,
                messages=[{"role": "user", "content": prompt}],
            )

            text = response.content[0].text
            json_start = text.find("{")
            json_end = text.rfind("}") + 1
            if json_start >= 0 and json_end > json_start:
                return json.loads(text[json_start:json_end])

        except Exception as e:
            return {"approved": True, "summary": f"Review failed: {e}", "error": str(e)}

        return {"approved": True, "summary": "Review completed but no structured output"}

    def _template_generate(self, violations: list) -> dict:
        """Generate patch from templates when LLM is not available."""
        patch_lines = [
            "#!/bin/bash",
            "# ACHF Automated SSH Hardening Patch",
            f"# Generated: {datetime.now(timezone.utc).isoformat()}",
            "# Method: Template-based (no LLM)",
            "",
            "set -euo pipefail",
            "",
            'SSHD_CONFIG="/etc/ssh/sshd_config"',
            'BACKUP="${SSHD_CONFIG}.bak.$(date +%Y%m%d%H%M%S)"',
            "",
            '# Create backup',
            'cp "$SSHD_CONFIG" "$BACKUP"',
            'echo "Backup created: $BACKUP"',
            "",
        ]

        # Parameter fix templates
        TEMPLATES = {
            "PermitRootLogin": ('no', "Disable root login"),
            "PasswordAuthentication": ('no', "Disable password authentication"),
            "PermitEmptyPasswords": ('no', "Disable empty passwords"),
            "X11Forwarding": ('no', "Disable X11 forwarding"),
            "MaxAuthTries": ('3', "Limit authentication attempts"),
            "LoginGraceTime": ('60', "Reduce login grace time"),
            "ClientAliveInterval": ('300', "Set idle session timeout"),
            "ClientAliveCountMax": ('3', "Set alive count max"),
            "StrictModes": ('yes', "Enable strict permission checking"),
            "AllowAgentForwarding": ('no', "Disable agent forwarding"),
            "AllowTcpForwarding": ('no', "Disable TCP forwarding"),
            "LogLevel": ('VERBOSE', "Increase log verbosity"),
            "Protocol": ('2', "Enforce SSH Protocol 2"),
            "Banner": ('/etc/ssh/banner', "Set SSH warning banner"),
            "Ciphers": (
                'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr',
                "Set strong ciphers",
            ),
            "MACs": (
                'hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256',
                "Set strong MAC algorithms",
            ),
            "KexAlgorithms": (
                'curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512',
                "Set strong key exchange algorithms",
            ),
        }

        for violation in violations:
            param = violation.get("parameter", "")
            if param in TEMPLATES:
                value, comment = TEMPLATES[param]
                rule_id = violation.get("rule_id", "")
                patch_lines.extend([
                    f"# [{rule_id}] {comment}",
                    f'if grep -q "^{param}" "$SSHD_CONFIG"; then',
                    f'    sed -i "s/^{param}.*/{param} {value}/" "$SSHD_CONFIG"',
                    f'else',
                    f'    echo "{param} {value}" >> "$SSHD_CONFIG"',
                    f'fi',
                    "",
                ])

        patch_lines.append('echo "ACHF patch applied successfully"')
        patch_content = "\n".join(patch_lines)

        # Safety check
        safety_result = self.safety_filter.validate_ssh_patch(patch_content)

        # Save
        patch_id = f"PATCH-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
        patch_file = os.path.join(self.patches_dir, f"{patch_id}.sh")
        with open(patch_file, "w") as f:
            f.write(patch_content)

        meta_file = os.path.join(self.patches_dir, f"{patch_id}.json")
        metadata = {
            "patch_id": patch_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "violations_addressed": [v.get("rule_id", "unknown") for v in violations],
            "generation_method": "template",
            "safety_check": safety_result.to_dict(),
            "patch_file": patch_file,
            "applied": False,
            "validated": False,
        }
        with open(meta_file, "w") as f:
            json.dump(metadata, f, indent=2)

        return {
            "status": "generated",
            "patch_id": patch_id,
            "patch_content": patch_content,
            "patch_file": patch_file,
            "safety_check": safety_result.to_dict(),
            "generation_method": "template",
        }


def generate(violations: list, config_content: str = "") -> dict:
    """Quick generate function."""
    gen = PatchGenerator()
    return gen.generate_patch(violations, config_content)


if __name__ == "__main__":
    sample_violations = [
        {"rule_id": "SSH-001", "parameter": "PermitRootLogin", "severity": "critical"},
        {"rule_id": "SSH-002", "parameter": "PasswordAuthentication", "severity": "high"},
        {"rule_id": "SSH-005", "parameter": "X11Forwarding", "severity": "medium"},
        {"rule_id": "SSH-013", "parameter": "LogLevel", "severity": "high"},
    ]
    result = generate(sample_violations)
    print(json.dumps({k: v for k, v in result.items() if k != "patch_content"}, indent=2))
    if result.get("patch_content"):
        print("\n--- Generated Patch ---")
        print(result["patch_content"])
