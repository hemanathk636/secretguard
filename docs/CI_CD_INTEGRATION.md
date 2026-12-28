# SecretGuard CI/CD Integration & SARIF 2.1.0 Guide (Stage G)

SecretGuard's offline publishing scanners (`artifact scan`, `docker image`, and `package scan`) share a unified SARIF 2.1.0 serializer, configurable severity gates, and safe atomic file output.

## CLI Usage

```bash
secretguard artifact scan <PATH> [--format text|json|sarif] [--json] [--output FILE] [--fail-on low|medium|high|critical|none] [--sarif-no-snippet]
secretguard docker image <IMAGE_TAR> [--format text|json|sarif] [--json] [--output FILE] [--fail-on low|medium|high|critical|none] [--sarif-no-snippet]
secretguard package scan <FILE> [--format text|json|sarif] [--json] [--output FILE] [--fail-on low|medium|high|critical|none] [--sarif-no-snippet]
```

- `--json` is preserved as an alias for `--format json`. Combining `--json` with `--format sarif` or `--format text` fails closed with exit code `2`.
- `--output <FILE>` writes atomically via an exclusive `0o600` temp file and **refuses existing symlinks, directories, and symlinked/missing parent directories**.
- `--sarif-no-snippet` omits redacted snippets completely from SARIF output for stricter compliance environments.

## Exit Codes & Severity Thresholds

| `--fail-on` | Fails (`1`) on severities |
|---|---|
| `low` (default) | `Low`, `Medium`, `High`, `Critical` |
| `medium` | `Medium`, `High`, `Critical` |
| `high` | `High`, `Critical` |
| `critical` | `Critical` |
| `none` | Never fails on findings |

**Fail-closed invariant:** Malformed archives, resource-budget violations, invalid flags, and `--output` write errors **always** exit `2`, even when `--fail-on none` is set.

## Privacy & Deterministic SARIF 2.1.0

- **No raw secrets:** `region.snippet.text` contains only already-redacted snippets (or is omitted with `--sarif-no-snippet`).
- **Sanitized URIs:** Windows backslashes, drive prefixes, `file://` schemes, `..` traversal segments, control chars, and BiDi overrides/isolates are normalized and percent-encoded.
- **Collision-resistant fingerprints:** `partialFingerprints["secretguard/v1"]` is a domain-separated, length-prefixed SHA-256 digest of `(scanner, rule_id, normalized_uri, line, redacted_snippet)`.
- **Bounded output:** Results are deterministically sorted and capped at `10,000` (`MAX_SARIF_RESULTS`), emitting a `toolExecutionNotifications` warning if truncated.

## GitHub Actions Usage

> **Release note (`build-from-source: "true"`):** `scripts/setup_action_binary.sh` currently pins release `v1.0.0`, which predates Stages E, D, F, and G. Until a future `v1.1+` release binary is published, publishing-gate modes (`artifact`, `docker-image`, `package`) **must** set `build-from-source: "true"` (the action fails closed otherwise).

- Reusable workflow: `.github/workflows/publishing-gate.yml`
- Examples:
  - `examples/github-actions/artifact-gate.yml`
  - `examples/github-actions/docker-image-gate.yml`
  - `examples/github-actions/package-gate.yml`

### Permissions & Fork PRs
- Default permissions are strictly `contents: read`.
- **Never** grant `security-events: write` globally or on untrusted `pull_request` runs from forks. If you choose to upload SARIF to GitHub Code Scanning, pin `github/codeql-action/upload-sarif` to a verified full 40-character commit SHA in a separate trusted job with explicit `security-events: write`.
- All action inputs are passed via `env:` and double-quoted to prevent shell expression injection from malicious filenames or branch names.

## Honest Limitations

- **GitHub Code Scanning URI mapping:** Code Scanning is designed for repository source paths. Logical archive/container URIs (such as `dist/pkg-1.0.tgz!/package/.npmrc` or `image.tar!/layer-0/etc/secret.env`) do **not** map automatically to clickable lines in PR diffs.
- **No native registry scanning:** SecretGuard scans exported offline tarballs, layouts, and archives only. It does not query Docker Hub, GHCR, npm, PyPI, or Maven Central.
- **Static & offline, not exhaustive:** Detection relies on static rules/heuristics and cannot guarantee catching every secret (e.g., obfuscated, encrypted, or runtime-generated values).
- **No signature or provenance verification:** Package and image scanning do not verify signatures, SBOMs, or supply-chain provenance.
- **SARIF persistence:** Uploaded SARIF files are stored persistently outside the runner. Keep uploads disabled if your policy forbids external report retention.

## Troubleshooting

- **Exit code `2` with `build-from-source` error:** Set `build-from-source: "true"` when using `mode: artifact|docker-image|package`.
- **Exit code `2` writing `--output`:** Ensure the parent directory exists, is not a symlink, and the target path is not an existing symlink or directory.
- **Exit code `2` on archive/image scan:** Input is malformed, unsupported, or exceeds Stage E resource budgets (`64 MiB` archive / `256 MiB` uncompressed / `10,000` entries / depth `3`).
