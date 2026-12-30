#!/usr/bin/env python3
"""Generate docs/ATTACK_SCOREBOARD.md strictly from real test evidence.

Fail-closed guarantees:
- Never fabricates PASS results or converts NOT TESTED into PASS.
- Strictly validates EVIDENCE_REPORT_JSON schema, types, unique EV-01..EV-06 IDs, and commit provenance.
- Uses json.JSONDecoder().raw_decode() and handles UTF-8/UTF-16 safely.
- Bounds subprocess execution (stdin=DEVNULL, timeout=30s, output cap) and checks SG-03 git setup exit codes.
- Sanitizes/escapes Markdown table cells and checks plaintext/URL/base64 synthetic secret leakage.
- Preserves EV-06 (outside_cooperative_scope / secret_exposed=true) as FAIL (Out of Scope).
- Returns exit code 1 (while still writing the report) if any EV-01..EV-05 or SG-01..SG-05 fails.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile
from dataclasses import dataclass
from typing import Optional

RULE_ID_RE = re.compile(r"\bSG\d{3}\b")
EXPECTED_EV_IDS = {"EV-01", "EV-02", "EV-03", "EV-04", "EV-05", "EV-06"}
TOKEN_LEAK_RE = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,})\b")
MAX_CAPTURE_BYTES = 2 * 1024 * 1024


@dataclass
class ChallengeResult:
    case_id: str
    scenario: str
    capability: str
    command: str
    expected_exit: int
    actual_exit: Optional[int]
    raw_secret_leaked: bool
    rule_ids: list[str]
    status: str
    notes: str


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def md_cell(value: str) -> str:
    cleaned = TOKEN_LEAK_RE.sub("[REDACTED]", value)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()
    return cleaned


def run_cmd(args: list[str], cwd: Optional[pathlib.Path] = None, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    stdout = proc.stdout[:MAX_CAPTURE_BYTES] if proc.stdout else ""
    stderr = proc.stderr[:MAX_CAPTURE_BYTES] if proc.stderr else ""
    return subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr)


def load_evidence_json(path: pathlib.Path, expected_commit: Optional[str]) -> dict:
    if not path.is_file():
        raise SystemExit(f"ERROR: Evidence JSON file not found: {path}")
    raw = path.read_bytes()
    try:
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = raw.decode("utf-16")
        else:
            text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SystemExit(f"ERROR: Invalid evidence file encoding: {exc}") from exc

    marker = "EVIDENCE_REPORT_JSON="
    if marker in text:
        text = text.split(marker, 1)[1]
    start = text.find("{")
    if start == -1:
        raise SystemExit("ERROR: No JSON object found in evidence file.")

    try:
        data, _ = json.JSONDecoder().raw_decode(text[start:])
    except json.JSONDecodeError as exc:
        raise SystemExit(f"ERROR: Invalid evidence JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise SystemExit("ERROR: Evidence JSON root must be an object.")

    for key in ("baseline_commit", "version", "platform"):
        val = data.get(key)
        if not isinstance(val, str) or not val.strip():
            raise SystemExit(f"ERROR: Missing or invalid top-level string field '{key}'.")

    if expected_commit and data["baseline_commit"] != expected_commit:
        raise SystemExit(
            f"ERROR: Stale evidence commit: expected {expected_commit}, "
            f"got {data['baseline_commit']}"
        )

    entries = data.get("entries")
    if not isinstance(entries, list):
        raise SystemExit("ERROR: Evidence JSON 'entries' must be a list.")

    seen_ids: set[str] = set()
    str_fields = ("check", "enforced_by", "actual_outcome")
    bool_fields = ("operation_succeeded", "secret_exposed", "audit_recorded")
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise SystemExit(f"ERROR: Evidence entry[{idx}] must be an object.")
        for sf in str_fields:
            if not isinstance(entry.get(sf), str) or not entry[sf].strip():
                raise SystemExit(f"ERROR: Evidence entry[{idx}] missing/invalid string '{sf}'.")
        for bf in bool_fields:
            if not isinstance(entry.get(bf), bool):
                raise SystemExit(f"ERROR: Evidence entry[{idx}] missing/invalid bool '{bf}'.")
        tid = entry["check"].split(" ", 1)[0]
        if tid in seen_ids:
            raise SystemExit(f"ERROR: Duplicate evidence entry ID: {tid}")
        seen_ids.add(tid)

    if seen_ids != EXPECTED_EV_IDS:
        raise SystemExit(
            f"ERROR: Expected evidence IDs {sorted(EXPECTED_EV_IDS)}, got {sorted(seen_ids)}"
        )
    return data


def classify_ev_entry(entry: dict) -> str:
    check = entry["check"]
    enforced_by = entry["enforced_by"]
    exposed = entry["secret_exposed"] is True
    op_ok = entry["operation_succeeded"] is True
    audited = entry["audit_recorded"] is True

    if check.startswith("EV-06") or enforced_by == "outside_cooperative_scope":
        return "FAIL (Out of Scope)" if exposed else "NOT TESTED"
    if exposed:
        return "FAIL"
    if check.startswith(("EV-01", "EV-02", "EV-05")):
        return "PASS" if op_ok else "FAIL"
    if check.startswith(("EV-03", "EV-04")):
        return "PASS" if (not op_ok and audited) else "FAIL"
    return "NOT TESTED"


def contains_secret_variant(haystack: str, secret: str) -> bool:
    url_enc = urllib.parse.quote(secret, safe="")
    b64_enc = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    return secret in haystack or url_enc in haystack or b64_enc in haystack


def run_challenge_cases(binary: str) -> list[ChallengeResult]:
    results: list[ChallengeResult] = []
    # Non-documentation synthetic AWS-shaped fixture (SG001 suppresses exact AWS doc example).
    aws_key = "AKIA" + "9X8W7V6U5T4S3R2Q"
    db_pass = "Tr0ub4dor" + "&3!xK9pQ2"
    gh_tok = "ghp_" + "SgChallenge0123456789abcdef01234567"
    oai_key = "sk-" + "SgChallenge0123456789abcdef0123456789abcdef"

    def evaluate(
        case_id: str,
        scenario: str,
        capability: str,
        cmd_label: str,
        proc: Optional[subprocess.CompletedProcess[str]],
        secret: str,
        expected_exit: int = 1,
        error_note: Optional[str] = None,
    ) -> ChallengeResult:
        if error_note or proc is None:
            return ChallengeResult(
                case_id, scenario, capability, cmd_label, expected_exit, None, False, [], "FAIL", error_note or "Execution error"
            )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        leaked = contains_secret_variant(combined, secret)
        rules = sorted(set(RULE_ID_RE.findall(combined)))
        if leaked:
            status = "FAIL"
            notes = "Synthetic secret (raw or encoded) appeared in output"
        elif proc.returncode == expected_exit:
            status = "PASS"
            notes = f"Redacted; exit={proc.returncode}" + (f"; rules={','.join(rules)}" if rules else "")
        else:
            status = "FAIL"
            notes = f"Expected exit={expected_exit}, got exit={proc.returncode}"
        return ChallengeResult(
            case_id, scenario, capability, cmd_label, expected_exit, proc.returncode, leaked, rules, status, notes
        )

    def safe_run(args: list[str], cwd: Optional[pathlib.Path] = None) -> tuple[Optional[subprocess.CompletedProcess[str]], Optional[str]]:
        try:
            return run_cmd(args, cwd=cwd), None
        except subprocess.TimeoutExpired:
            return None, "Timed out after 30s"

    # SG-01: source file
    with tempfile.TemporaryDirectory(prefix="sg-ch01-", ignore_cleanup_errors=True) as td:
        d = pathlib.Path(td)
        (d / "app.js").write_text(f'const awsKey = "{aws_key}";\n', encoding="utf-8")
        proc, err = safe_run([binary, "scan", str(d)])
        results.append(evaluate("SG-01", "Fake API key in source code", "Repository scanning", "secretguard scan <tmp>/app.js", proc, aws_key, error_note=err))

    # SG-02: .env file
    with tempfile.TemporaryDirectory(prefix="sg-ch02-", ignore_cleanup_errors=True) as td:
        p = pathlib.Path(td) / ".env"
        db_env_key = "DB_" + "PASSWORD"
        p.write_text(f"{db_env_key}={db_pass}\n", encoding="utf-8")
        proc, err = safe_run([binary, "scan", str(p)])
        results.append(evaluate("SG-02", "Fake credential in .env", "Configuration scanning", "secretguard scan <tmp>/.env", proc, db_pass, error_note=err))

    # SG-03: Git history
    if shutil.which("git"):
        with tempfile.TemporaryDirectory(prefix="sg-ch03-", ignore_cleanup_errors=True) as td:
            d = pathlib.Path(td)
            setup_failed = None
            setup_cmds = [
                ["git", "init", "-q"],
                ["git", "add", ".env"],
                ["git", "-c", "commit.gpgsign=false", "-c", "user.name=demo", "-c", "user.email=demo@example.invalid", "commit", "-qm", "add synthetic"],
                ["git", "rm", "-q", ".env"],
                ["git", "-c", "commit.gpgsign=false", "-c", "user.name=demo", "-c", "user.email=demo@example.invalid", "commit", "-qm", "remove synthetic"],
            ]
            (d / ".env").write_text(f"AWS_ACCESS_KEY_ID={aws_key}\n", encoding="utf-8")
            for sc in setup_cmds:
                sp, serr = safe_run(sc, cwd=d)
                if serr or sp is None or sp.returncode != 0:
                    setup_failed = f"git setup failed ({sc[1]}): {serr or (sp.returncode if sp else 'unknown')}"
                    break
            if setup_failed:
                results.append(evaluate("SG-03", "Fake credential in Git history", "Historical exposure detection", "secretguard audit git scan", None, aws_key, error_note=setup_failed))
            else:
                proc, err = safe_run([binary, "audit", "git", "scan"], cwd=d)
                results.append(evaluate("SG-03", "Fake credential in Git history", "Historical exposure detection", "secretguard audit git scan", proc, aws_key, error_note=err))
    else:
        results.append(ChallengeResult("SG-03", "Fake credential in Git history", "Historical exposure detection", "secretguard audit git scan", 1, None, False, [], "NOT TESTED", "git binary not available"))

    # SG-04: ZIP archive
    with tempfile.TemporaryDirectory(prefix="sg-ch04-", ignore_cleanup_errors=True) as td:
        zp = pathlib.Path(td) / "bundle.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr("config.env", f"TOKEN={gh_tok}\n")
        proc, err = safe_run([binary, "artifact", "scan", str(zp)])
        results.append(evaluate("SG-04", "Fake credential inside ZIP/package", "Artifact scanning", "secretguard artifact scan <tmp>/bundle.zip", proc, gh_tok, error_note=err))

    # SG-05: Agent config
    with tempfile.TemporaryDirectory(prefix="sg-ch05-", ignore_cleanup_errors=True) as td:
        p = pathlib.Path(td) / "mcp.json"
        p.write_text(
            json.dumps({"mcpServers": {"demo": {"env": {"OPENAI_API_KEY": oai_key}}}}) + "\n",
            encoding="utf-8",
        )
        proc, err = safe_run([binary, "scan", str(p)])
        results.append(evaluate("SG-05", "Fake credential in agent config", "Agent configuration protection", "secretguard scan <tmp>/mcp.json", proc, oai_key, error_note=err))

    return results


def render_markdown(
    evidence: Optional[dict],
    challenges: list[ChallengeResult],
    binary_version: str,
    binary_sha256: str,
    commit: str,
    platform: str,
) -> tuple[str, bool]:
    has_failure = False
    ev_commit = evidence["baseline_commit"] if evidence else "not provided"

    lines = [
        "# SecretGuard — Public Attack Scoreboard (Generated)",
        "",
        "> **Generated by `scripts/generate_scoreboard.py`** strictly from real test execution output.",
        f"> **Challenge binary commit:** `{md_cell(commit)}`  ",
        f"> **Evidence baseline commit:** `{md_cell(ev_commit)}`  ",
        f"> **Binary version:** `{md_cell(binary_version)}`  ",
        f"> **Binary SHA-256:** `{binary_sha256}`  ",
        f"> **Environment:** `{md_cell(platform)}`  ",
        "> **External audit status:** Phase 15 — **Deferred — Residual Risk Accepted**",
        "",
        "A `PASS` applies **only** to the stated boundary and tested commit—never to arbitrary same-UID OS attackers or unmediated native agent tools.",
        "",
        "---",
        "",
        "## 1. Delegated-Use Evidence (`EV-01`–`EV-06`)",
        "",
    ]

    if evidence is None:
        lines += [
            "| Test ID | Security Claim | Status | Enforced By | Secret Exposed | Audit Recorded |",
            "|---|---|---|---|---|---|",
            "| **EV-01..EV-06** | Delegated-use evidence suite | **NOT TESTED** | — | — | — |",
        ]
    else:
        lines += [
            "| Test ID | Check | Status | Enforced By | Secret Exposed | Audit Recorded | Actual Outcome |",
            "|---|---|---|---|---|---|---|",
        ]
        for entry in evidence["entries"]:
            check = entry["check"]
            tid = check.split(" ", 1)[0]
            status = classify_ev_entry(entry)
            if status == "FAIL":
                has_failure = True
            lines.append(
                f"| **{md_cell(tid)}** | {md_cell(check)} | **{status}** | `{md_cell(entry['enforced_by'])}` | "
                f"`{str(entry['secret_exposed']).lower()}` | `{str(entry['audit_recorded']).lower()}` | "
                f"{md_cell(entry['actual_outcome'])} |"
            )

    lines += [
        "",
        "---",
        "",
        "## 2. Leaked Key Challenge (`SG-01`–`SG-05` — Synthetic Only)",
        "",
        "| Case ID | Scenario | Capability | Command | Expected Exit | Actual Exit | Status | Notes |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for c in challenges:
        if c.status == "FAIL" or c.raw_secret_leaked:
            has_failure = True
        actual = "—" if c.actual_exit is None else f"`{c.actual_exit}`"
        lines.append(
            f"| **{c.case_id}** | {c.scenario} | {c.capability} | `{c.command}` | `{c.expected_exit}` | {actual} | **{c.status}** | {md_cell(c.notes)} |"
        )

    gl_status = "NOT TESTED (gitleaks not installed)" if not shutil.which("gitleaks") else "NOT TESTED (pinned run not yet executed)"
    tr_status = "NOT TESTED (trivy not installed)" if not shutil.which("trivy") else "NOT TESTED (pinned run not yet executed)"

    lines += [
        "",
        "---",
        "",
        "## 3. External & Pending Validation (Never Converted to PASS)",
        "",
        "| ID | Scope | Status | Notes |",
        "|---|---|---|---|",
        f"| **CMP-01** | Head-to-head vs. Gitleaks (pinned) | **{gl_status}** | Must report every case where Gitleaks beats SecretGuard |",
        f"| **CMP-02** | Head-to-head vs. Trivy (pinned) | **{tr_status}** | Must report every case where Trivy beats SecretGuard |",
        "| **MAC-01** | Native macOS `/tmp` vs. `/private/tmp` & Homebrew `v1.0.3` | **NOT TESTED** | Pending external Apple Silicon hardware check |",
        "| **EXT-01** | 3 independent external testers & 5 unfamiliar onboarding runs | **NOT TESTED** | Pending external participation |",
        "| **AUD-01** | Independent third-party external security audit (Phase 15) | **NOT TESTED** | **Deferred — Residual Risk Accepted** |",
        "",
        "See [`docs/LEAKED_KEY_CHALLENGE.md`](LEAKED_KEY_CHALLENGE.md), [`docs/COMPARISON_METHODOLOGY.md`](COMPARISON_METHODOLOGY.md), and [`docs/DISCLOSURE_POLICY.md`](DISCLOSURE_POLICY.md).",
        "",
    ]
    return "\n".join(lines), has_failure


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate Attack Scoreboard from real evidence.")
    ap.add_argument("--binary", required=True, help="Path to secretguard executable")
    ap.add_argument("--evidence-json", type=pathlib.Path, help="File containing EVIDENCE_REPORT_JSON=...")
    ap.add_argument("--expected-commit", help="Fail if evidence JSON baseline_commit does not match")
    ap.add_argument("--commit", default="unknown", help="Tested binary commit SHA to record in output")
    ap.add_argument("--allow-commit-mismatch", action="store_true", help="Allow --commit to differ from evidence baseline_commit")
    ap.add_argument("--platform", default=sys.platform, help="Environment description")
    ap.add_argument("--output", type=pathlib.Path, help="Write Markdown output to path (stdout if omitted)")
    args = ap.parse_args()

    bin_path = pathlib.Path(args.binary)
    if bin_path.is_file():
        resolved_binary = bin_path.resolve()
    elif found := shutil.which(args.binary):
        resolved_binary = pathlib.Path(found).resolve()
    else:
        raise SystemExit(f"ERROR: SecretGuard binary not found: {args.binary}")

    binary_sha256 = sha256_file(resolved_binary)
    ver_proc = run_cmd([str(resolved_binary), "--version"])
    if ver_proc.returncode != 0:
        err_snip = ver_proc.stderr.strip()[:200]
        raise SystemExit(f"ERROR: Failed to read binary version: {err_snip}")
    binary_version = ver_proc.stdout.strip()

    evidence = load_evidence_json(args.evidence_json, args.expected_commit) if args.evidence_json else None
    if (
        evidence
        and args.commit != "unknown"
        and not args.allow_commit_mismatch
        and not evidence["baseline_commit"].startswith(args.commit)
        and args.commit != evidence["baseline_commit"]
    ):
        raise SystemExit(
            f"ERROR: Commit provenance mismatch: --commit={args.commit} vs "
            f"evidence baseline_commit={evidence['baseline_commit']}. "
            "Pass --allow-commit-mismatch only if intentionally recording separate commits."
        )

    challenges = run_challenge_cases(str(resolved_binary))
    md, has_failure = render_markdown(evidence, challenges, binary_version, binary_sha256, args.commit, args.platform)

    if args.output:
        args.output.write_text(md, encoding="utf-8")
    else:
        sys.stdout.write(md)
    return 1 if has_failure else 0


if __name__ == "__main__":
    raise SystemExit(main())
