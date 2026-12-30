# SecretGuard — Leaked Key Challenge (Initial Five Synthetic Cases)

> **Safety Rule:** Use **synthetic credentials only**. Never submit, paste, commit, or test real leaked credentials.  
> **Scope:** Local disposable directories only. No public bounty or monetary reward is offered by this draft specification.  
> **Exit-Code Contract:** `0` = clean / below threshold, `1` = findings detected, `2` = operational / usage / malformed-input error.

These five cases let any developer independently reproduce SecretGuard's core detection capabilities across repositories, configuration, Git history, release artifacts, and agent configs.

---

## Challenge Matrix

| ID | Scenario | Capability | Expected Exit Code | Relevant Coverage |
|---|---|---|---|---|
| **SG-01** | Fake API key in source code | Repository scanning | `1` | `src/patterns.rs`, `tests/scanner_remediation_test.rs` |
| **SG-02** | Fake credential in `.env` | Configuration scanning | `1` | `tests/detection_quality_test.rs` |
| **SG-03** | Fake credential in Git history | Historical exposure detection | `1` | `secretguard audit git scan` |
| **SG-04** | Fake credential inside ZIP/package | Artifact scanning | `1` | `tests/artifact_test.rs`, `tests/sarif_test.rs` |
| **SG-05** | Fake credential in agent configuration | Agent configuration protection | `1` | `tests/mcp_security_test.rs`, `src/mcp.rs` |

---

## Case-by-Case Reproduction (macOS / Linux)

> All synthetic values below are constructed at runtime so documentation scans remain clean.

### SG-01 — Fake API Key in Source Code
- **Setup & Run:**
  ```bash
  SG_CH="$(mktemp -d /tmp/sg-ch-01-XXXXXX)"
  printf 'const awsKey = "%s%s";\n' 'AKIA' 'IOSFODNN7EXAMPLE' > "$SG_CH/app.js"
  secretguard scan "$SG_CH"
  echo "exit=$?"
  ```
- **Expected:** Finding `SG001` (AWS Access Key), redacted output (`[REDACTED]`), `exit=1`.
- **Cleanup:** `rm -rf "$SG_CH"`
- **Known Limitations:** Pattern + entropy detection is not exhaustive; obfuscated or split strings may evade single-line matching.

### SG-02 — Fake Credential in `.env`
- **Setup & Run:**
  ```bash
  SG_CH="$(mktemp -d /tmp/sg-ch-02-XXXXXX)"
  printf 'DB_PASSWORD=%s%s\n' 'Tr0ub4dor' '&3!xK9pQ2' > "$SG_CH/.env"
  secretguard scan "$SG_CH/.env"
  echo "exit=$?"
  ```
- **Expected:** Finding `SG026` (Database Password Assignment), value redacted, `exit=1`.
- **Cleanup:** `rm -rf "$SG_CH"`
- **Known Limitations:** Placeholder filtering (`changeme`, `password`, `example`, etc.) aims to avoid false positives; PR #69 extends exact hyphenated matches (`replace-me`, `your-secret-here`) once merged.

### SG-03 — Fake Credential in Git History
- **Setup & Run:**
  ```bash
  SG_CH="$(mktemp -d /tmp/sg-ch-03-XXXXXX)"
  git -C "$SG_CH" init -q
  printf 'AWS_ACCESS_KEY_ID=%s%s\n' 'AKIA' 'IOSFODNN7EXAMPLE' > "$SG_CH/.env"
  git -C "$SG_CH" add .env && git -C "$SG_CH" -c user.name=demo -c user.email=demo@example.invalid commit -qm "add synthetic key"
  git -C "$SG_CH" rm -q .env && git -C "$SG_CH" -c user.name=demo -c user.email=demo@example.invalid commit -qm "remove synthetic key"
  (cd "$SG_CH" && secretguard audit git scan)
  echo "exit=$?"
  ```
- **Expected:** Detects the removed synthetic key in historical commit diff, redacted output, `exit=1`.
- **Cleanup:** `rm -rf "$SG_CH"`
- **Known Limitations:** Historical commits remain in Git object storage until rewritten (e.g., `git filter-repo`) and any real exposed key is rotated.

### SG-04 — Fake Credential Inside ZIP / Package
- **Setup & Run:**
  ```bash
  SG_CH="$(mktemp -d /tmp/sg-ch-04-XXXXXX)"
  printf 'TOKEN=%s%s\n' 'ghp_' 'SgChallenge0123456789abcdef01234567' > "$SG_CH/config.env"
  (cd "$SG_CH" && zip -q bundle.zip config.env)
  secretguard artifact scan "$SG_CH/bundle.zip"
  echo "exit=$?"
  ```
- **Expected:** Detects the synthetic GitHub token inside `bundle.zip!/config.env`, redacted output, `exit=1`.
- **Cleanup:** `rm -rf "$SG_CH"`
- **Known Limitations:** Archive scanning enforces strict byte, entry, and nesting-depth bounds to prevent zip bombs/DoS.

### SG-05 — Fake Credential in Agent Configuration
- **Setup & Run:**
  ```bash
  SG_CH="$(mktemp -d /tmp/sg-ch-05-XXXXXX)"
  printf '{"mcpServers":{"demo":{"env":{"OPENAI_API_KEY":"%s%s"}}}}\n' 'sk-' 'SgChallenge0123456789abcdef0123456789abcdef' > "$SG_CH/mcp.json"
  secretguard scan "$SG_CH/mcp.json"
  echo "exit=$?"
  ```
- **Expected:** Detects the synthetic OpenAI-style key inside `mcp.json`, redacted output, `exit=1`.
- **Cleanup:** `rm -rf "$SG_CH"`
- **Known Limitations:** Scanning finds plaintext keys in config files; it does **not** prevent native agent tools outside cooperative MCP mediation from reading unencrypted files under the same OS UID.

---

## Status Note

These five scenarios are **specification-ready** using existing SecretGuard commands and synthetic fixtures. They have **not** yet been run by external challenge participants.
