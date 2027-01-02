# SecretGuard Package Manager Distribution (Stage 1B)

> **Status:** In-repository manifests and templates prepared for `v1.0.3` using verified published GitHub Release assets.
> **Not yet submitted externally:** No upstream WinGet PR, Scoop bucket repo push, or external Homebrew tap update has been performed.

## Trust Model Matrix

| Distribution Channel | SHA-256 Integrity | Offline Minisign Signature | GitHub OIDC SLSA Provenance | Status |
|---|---|---|---|---|
| `install.sh` (macOS / Linux) | Mandatory | **Mandatory** (pinned pubkey) | **Mandatory** (`--deny-self-hosted-runners`) | Primary verified installer |
| `install.ps1` (Windows) | Mandatory | **Mandatory** (pinned pubkey) | **Mandatory** (`--deny-self-hosted-runners`) | Primary verified installer |
| Homebrew (`Formula/secretguard.rb`) | Mandatory (pinned) | Not executed natively by Brew | Not executed natively by Brew | In-repo formula (`x86_64` + Apple Silicon) |
| Scoop (`packaging/scoop/secretguard.json`) | Mandatory (pinned) | Not executed natively by Scoop | Not executed natively by Scoop | Template ready (`x64` Windows) |
| WinGet (`packaging/winget/.../1.0.3/`) | Mandatory (pinned) | Not executed natively by WinGet | Not executed natively by WinGet | Template ready (`x64` Windows) |

## Important Security Rule
Package-manager SHA-256 verification is **integrity only**, not equivalent to SecretGuard's dual-layer authenticity model (Minisign + GitHub OIDC SLSA provenance). Every package-manager manifest includes an explicit trust notice directing security-sensitive users to `install.sh` or `install.ps1`.

Users who install via a package manager can independently verify the downloaded release archive with `minisign` and `gh attestation verify` against the pinned public key in `scripts/release_trust.json`.

## Verified `v1.0.3` Release Artifacts
- `secretguard-aarch64-apple-darwin.tar.gz` — `681f66d1af98528e919c73a70858ff77bbb6e9361b63a7dbb0c13234c8828af1`
- `secretguard-x86_64-apple-darwin.tar.gz` — `98774194ec37aa5e8f34460e351a198af1c3996a4ad0eb2f7d8c22582c27853d`
- `secretguard-x86_64-unknown-linux-gnu.tar.gz` — `a1e2d259e56517ab4de9d8bc294ca02483e99b26eef10871cccb4848cf450dbb`
- `secretguard-x86_64-pc-windows-msvc.zip` — `aa232d136c4008f8271c90222e87c1aed705792066a5451d27b2cff8d41c4cee`
- Prebuilt `linux/aarch64` and `windows/arm64` binaries are **not yet published** (tracked separately as Stage 1C).
