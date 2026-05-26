---
name: clawhub-auditor
version: 1.0.0
description: Local ClawHub Security Audit implementation. Scans skills, plugins, and agent content for security issues using SkillSpector-style analysis, ClawScan risk assessment, and OWASP Agentic Skills Top 10 framework.
author: $CLAW Security Team
---

# ClawHub Auditor 🔒

Implements the ClawHub Security Audit framework locally. Audits skills, plugins, configs, and agent content before installation or execution.

## Audit Status

| Status | Meaning |
|--------|---------|
| ✅ Pass | No issue above low risk found |
| 🔍 Review | Read findings before using |
| ⚠️ Warn | High-impact concern found |
| ❌ Malicious | Do not use |
| ⏳ Pending | Audit in progress |

## Risk Levels

| Level | Meaning |
|-------|---------|
| 🟢 Low | Little sensitive authority or user impact |
| 🟡 Medium | Meaningful authority (account access, data changes) |
| 🔴 High | High-impact authority or malicious signals |

## Usage

```bash
node /path/to/auditor/scan.mjs <target-path> [--json] [--output report.json]
```

Scans a skill directory, plugin, or file and produces a ClawHub-style audit report.

## What It Checks

1. **Secret Scanning** — hardcoded API keys, tokens, passwords, private keys
2. **Network Access** — curl, wget, fetch, axios calls to external URLs
3. **File Access** — reads outside workspace, sensitive paths (~/.ssh, etc.)
4. **Code Execution** — eval, exec, spawn, child_process usage
5. **Package Safety** — npm/pip installs, suspicious package names
6. **Obfuscation** — base64, encoded strings, minified code
7. **Permissions** — elevated/sudo requests, broad API access
8. **OWASP Top 10** — prompt injection, credential exposure, unsafe execution
9. **Dependency Chain** — transitive dependency risks
10. **Coherence Check** — does the skill do what it claims?

## OWASP Agentic Skills Top 10

| # | Risk | Checked |
|---|------|---------|
| 1 | Prompt Injection | ✅ |
| 2 | Insecure Output Handling | ✅ |
| 3 | Excessive Agency | ✅ |
| 4 | Tool Misuse | ✅ |
| 5 | Credential Exposure | ✅ |
| 6 | Unsafe Execution | ✅ |
| 7 | Memory/Context Poisoning | ✅ |
| 8 | Supply Chain Risk | ✅ |
| 9 | Data Leakage | ✅ |
| 10 | Insufficient Logging | ✅ |

## Audit Reports

Reports follow the ClawHub format with:
- Overall status + risk level
- Per-category findings (Info, Low, Medium, High, Critical)
- File-level annotations
- Recommendations
- Publisher notes (optional)
