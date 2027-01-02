#!/usr/bin/env bash
set -euo pipefail

# SecretGuard 1-Line Universal Installer for macOS and Linux
# Trust Model:
#   - Never falls back to an unpinned/stale tag (e.g. v1.0.0) or source build.
#   - SHA-256 checksums verify download integrity only; cryptographic authenticity
#     (GitHub OIDC SLSA provenance via `gh` AND offline Minisign over SHA256SUMS
#     using a pinned public key) is MANDATORY before extraction.

REPO="hemanathk636/secretguard"
PINNED_MINISIGN_PUBKEY="RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
RELEASE_API_URL="${SECRETGUARD_RELEASE_API_URL:-https://api.github.com/repos/${REPO}/releases/latest}"
RELEASE_BASE_URL="${SECRETGUARD_RELEASE_BASE_URL:-https://github.com/${REPO}/releases/download}"
SKIP_HOOK="${SECRETGUARD_SKIP_HOOK:-0}"

for arg in "$@"; do
  case "$arg" in
    --no-hook) SKIP_HOOK="1" ;;
    --help|-h)
      echo "Usage: install.sh [--no-hook]"
      echo "  --no-hook                Skip modifying shell rc files (~/.zshrc, ~/.bashrc)."
      echo "  SECRETGUARD_SKIP_HOOK=1  Same as --no-hook."
      echo "  INSTALL_DIR=<path>       Override install dir (default: /usr/local/bin; non-root: \$HOME/.local/bin)."
      exit 0
      ;;
    *)
      echo "❌ Error: Unknown option '$arg'. Use --help for usage." >&2
      exit 2
      ;;
  esac
done

echo "🛡️ Installing SecretGuard..."

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  linux)
    case "$ARCH" in
      x86_64) TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64)
        echo "❌ Unsupported platform: Linux $ARCH (no aarch64-unknown-linux-gnu release binary is currently published)." >&2
        echo "   Published binaries: linux/x86_64, macos/arm64, macos/x86_64, windows/x86_64." >&2
        echo "   On Linux ARM64, build from source with Rust >= 1.88 (cargo build --release --locked)." >&2
        exit 1
        ;;
      *) echo "❌ Unsupported architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  darwin)
    case "$ARCH" in
      x86_64) TARGET="x86_64-apple-darwin" ;;
      arm64) TARGET="aarch64-apple-darwin" ;;
      *) echo "❌ Unsupported architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "❌ Unsupported OS: $OS. For Windows, use install.ps1 or download from GitHub Releases." >&2
    exit 1
    ;;
esac

# 2. Mandatory Dual-Layer Authenticity & Provenance Verification (Minisign + GitHub OIDC)
#    Validate trust root and required tooling BEFORE downloading release archives.
if [ -n "${SECRETGUARD_MINISIGN_PUBKEY:-}" ]; then
  echo "❌ Security Error: SECRETGUARD_MINISIGN_PUBKEY environment override is prohibited; installers enforce the pinned production trust root only." >&2
  exit 1
fi
if [ -z "${PINNED_MINISIGN_PUBKEY:-}" ]; then
  echo "❌ Security Error: Production Minisign public key is not configured in install.sh (PINNED_MINISIGN_PUBKEY is empty)." >&2
  echo "   Single-layer verification and env overrides are prohibited; failing closed." >&2
  exit 1
fi

MISSING_PREREQS=()
BROKEN_PREREQS=()
if ! MINISIGN_PATH="$(command -v minisign 2>/dev/null)"; then
  MISSING_PREREQS+=("minisign")
elif [ ! -x "$MINISIGN_PATH" ] || ! minisign -v >/dev/null 2>&1; then
  BROKEN_PREREQS+=("minisign ($MINISIGN_PATH)")
fi
if ! GH_PATH="$(command -v gh 2>/dev/null)"; then
  MISSING_PREREQS+=("gh")
elif [ ! -x "$GH_PATH" ] || ! gh --version >/dev/null 2>&1; then
  BROKEN_PREREQS+=("gh ($GH_PATH)")
fi
if [ "${#MISSING_PREREQS[@]}" -gt 0 ] || [ "${#BROKEN_PREREQS[@]}" -gt 0 ]; then
  if [ "${#MISSING_PREREQS[@]}" -gt 0 ]; then
    echo "❌ Security Error: Missing required verification tool(s): ${MISSING_PREREQS[*]} (failing closed; no downgrade)." >&2
  fi
  if [ "${#BROKEN_PREREQS[@]}" -gt 0 ]; then
    echo "❌ Security Error: Required verification tool(s) found but not executable/usable: ${BROKEN_PREREQS[*]} (failing closed)." >&2
  fi
  echo "   Both 'minisign' (offline signature) and 'gh' (OIDC SLSA provenance) are mandatory." >&2
  if [ "${#MISSING_PREREQS[@]}" -gt 0 ]; then
    if command -v brew >/dev/null 2>&1; then
      echo "   Install with Homebrew: brew install ${MISSING_PREREQS[*]}" >&2
    elif [ "$OS" = "linux" ] && command -v apt-get >/dev/null 2>&1; then
      if [[ " ${MISSING_PREREQS[*]} " == *" minisign "* ]]; then
        echo "   Install minisign (apt): sudo apt-get install -y minisign" >&2
      fi
      if [[ " ${MISSING_PREREQS[*]} " == *" gh "* ]]; then
        echo "   Install gh CLI:         https://cli.github.com/" >&2
      fi
    elif [ "$OS" = "linux" ] && command -v dnf >/dev/null 2>&1; then
      echo "   Install with dnf: sudo dnf install -y ${MISSING_PREREQS[*]}" >&2
    else
      echo "   Install missing tool(s) (${MISSING_PREREQS[*]}) via your package manager (gh: https://cli.github.com/, minisign: https://jedisct1.github.io/minisign/)." >&2
    fi
  fi
  echo "   Alternative (verified tap): brew install hemanathk636/tap/secretguard" >&2
  exit 1
fi

curl_fetch() {
  local url="$1"
  shift
  case "$url" in
    http://127.0.0.1:*)
      curl -fsSL "$url" "$@"
      ;;
    *)
      curl -fsSL --proto '=https' --tlsv1.2 "$url" "$@"
      ;;
  esac
}

if [ -n "${SECRETGUARD_VERSION:-}" ]; then
  LATEST_TAG="$SECRETGUARD_VERSION"
else
  LATEST_TAG="$(curl_fetch "$RELEASE_API_URL" | grep '"tag_name":' | head -n1 | sed -E 's/.*"([^"]+)".*/\1/' || true)"
  if [ -z "$LATEST_TAG" ]; then
    echo "❌ Security Error: Failed to resolve latest release tag from GitHub API (silent version fallback prohibited)." >&2
    echo "   Set SECRETGUARD_VERSION=vX.Y.Z explicitly or retry later." >&2
    exit 1
  fi
fi

case "$LATEST_TAG" in
  *$'\n'*|*$'\r'*)
    echo "❌ Security Error: Release tag must not contain newline characters. Aborting." >&2
    exit 1
    ;;
esac
TAG_LINES="$(printf '%s\n' "$LATEST_TAG" | grep -c . || true)"
if [ "$TAG_LINES" -ne 1 ] || ! printf '%s\n' "$LATEST_TAG" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "❌ Security Error: Invalid release tag format '${LATEST_TAG}'. Aborting." >&2
  exit 1
fi

ARCHIVE="secretguard-${TARGET}.tar.gz"
URL="${RELEASE_BASE_URL}/${LATEST_TAG}/${ARCHIVE}"
SUMS_URL="${RELEASE_BASE_URL}/${LATEST_TAG}/SHA256SUMS"
EXPECTED_WORKFLOW="${REPO}/.github/workflows/release.yml"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading SecretGuard (${TARGET}) ${LATEST_TAG}..."
curl_fetch "$URL" -o "${TMP_DIR}/${ARCHIVE}"
curl_fetch "${URL}.sha256" -o "${TMP_DIR}/${ARCHIVE}.sha256"

# 1. Integrity check (strict single-line .sha256 format + digest check; NOT proof of authenticity)
echo "🔒 Verifying SHA-256 download integrity checksum..."
ARCHIVE_RE="${ARCHIVE//./\\.}"
CLEAN_CS="$(tr -d '\r' < "${TMP_DIR}/${ARCHIVE}.sha256")"
CS_LINES="$(printf '%s\n' "$CLEAN_CS" | grep -c . || true)"
if [ "$CS_LINES" -ne 1 ] || ! printf '%s\n' "$CLEAN_CS" | grep -Eq "^[0-9a-fA-F]{64}[[:space:]]+\*?${ARCHIVE_RE}$"; then
  echo "❌ Security Error: Malformed or mismatched .sha256 sidecar for ${ARCHIVE}. Aborting." >&2
  exit 1
fi

EXPECTED_SHA="$(printf '%s\n' "$CLEAN_CS" | awk '{print tolower($1)}')"
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"
else
  echo "❌ Security Error: Neither sha256sum nor shasum is available. Cannot verify archive integrity!" >&2
  exit 1
fi

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "❌ Security Error: SHA-256 checksum mismatch for ${ARCHIVE}! Aborting." >&2
  exit 1
fi

# Dual-layer trust root and prerequisites were verified before download.
echo "🔏 Verifying offline Minisign signature on SHA256SUMS against pinned public key..."
curl_fetch "$SUMS_URL" -o "${TMP_DIR}/SHA256SUMS" || {
  echo "❌ Security Error: Failed to download SHA256SUMS. Unsigned release rejected." >&2
  exit 1
}
curl_fetch "${SUMS_URL}.minisig" -o "${TMP_DIR}/SHA256SUMS.minisig" || {
  echo "❌ Security Error: Failed to download SHA256SUMS.minisig. Unsigned release rejected." >&2
  exit 1
}
minisign -Vm "${TMP_DIR}/SHA256SUMS" -x "${TMP_DIR}/SHA256SUMS.minisig" -P "$PINNED_MINISIGN_PUBKEY" || {
  echo "❌ Security Error: Minisign signature verification failed! Untrusted release. Aborting." >&2
  exit 1
}
MATCHED_SUM_COUNT="$(awk -v target="$ARCHIVE" '$2 == target {c++} END {print c+0}' "${TMP_DIR}/SHA256SUMS")"
if [ "$MATCHED_SUM_COUNT" -ne 1 ]; then
  echo "❌ Security Error: Archive entry missing or duplicated in signed SHA256SUMS (count=${MATCHED_SUM_COUNT}). Aborting." >&2
  exit 1
fi
SIGNED_SHA="$(awk -v target="$ARCHIVE" '$2 == target {print tolower($1)}' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$SIGNED_SHA" ] || [ "$SIGNED_SHA" != "$ACTUAL_SHA" ]; then
  echo "❌ Security Error: Archive digest (${ACTUAL_SHA}) does not match signed SHA256SUMS (${SIGNED_SHA:-missing}). Aborting." >&2
  exit 1
fi
echo "✅ Minisign cryptographic signature and SHA256SUMS binding verified."

echo "🔍 Verifying GitHub build provenance attestation (repo=${REPO}, workflow=${EXPECTED_WORKFLOW}, tag=${LATEST_TAG})..."
gh attestation verify "${TMP_DIR}/${ARCHIVE}" \
  --repo "$REPO" \
  --signer-workflow "$EXPECTED_WORKFLOW" \
  --source-ref "refs/tags/${LATEST_TAG}" \
  --deny-self-hosted-runners || {
  echo "❌ Security Error: GitHub build provenance attestation verification failed! Untrusted or tampered release. Aborting." >&2
  exit 1
}
echo "✅ GitHub build provenance attestation verified."

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"

if [ ! -d "$INSTALL_DIR" ]; then
  mkdir -p "$INSTALL_DIR" 2>/dev/null || true
fi

if [ -d "$INSTALL_DIR" ] && [ -w "$INSTALL_DIR" ]; then
  mv "${TMP_DIR}/secretguard" "$INSTALL_DIR/secretguard"
  chmod +x "$INSTALL_DIR/secretguard"
else
  echo "Note: $INSTALL_DIR is not writable without elevation."
  echo "      To install without sudo, re-run with: INSTALL_DIR=\"\$HOME/.local/bin\""
  echo "Installing to $INSTALL_DIR requires sudo permissions:"
  sudo mkdir -p "$INSTALL_DIR"
  sudo mv "${TMP_DIR}/secretguard" "$INSTALL_DIR/secretguard"
  sudo chmod +x "$INSTALL_DIR/secretguard"
fi

echo "✅ Installed secretguard binary to $INSTALL_DIR/secretguard"

HOOK_SHELL=""
RC_FILE=""
_SHELL="${SHELL:-}"
case "${_SHELL##*/}" in
  zsh)
    HOOK_SHELL="zsh"
    RC_FILE="$HOME/.zshrc"
    ;;
  bash)
    HOOK_SHELL="bash"
    RC_FILE="$HOME/.bashrc"
    ;;
esac

if [ "$SKIP_HOOK" = "1" ]; then
  echo "ℹ️ Skipping shell hook modification (--no-hook / SECRETGUARD_SKIP_HOOK=1)."
elif [ ! -t 0 ] && [ "${SECRETGUARD_FORCE_HOOK:-0}" != "1" ]; then
  echo "ℹ️ Non-interactive environment detected; skipping automatic shell rc modification."
  if [ -n "$HOOK_SHELL" ] && [ -n "$RC_FILE" ]; then
    echo "   To enable shell protection manually, add to ${RC_FILE}:"
    echo "     eval \"\$(secretguard hook ${HOOK_SHELL})\""
  fi
elif [ -n "$HOOK_SHELL" ] && [ -n "$RC_FILE" ]; then
  if [ -L "$RC_FILE" ]; then
    echo "⚠️ Refusing to modify symlinked shell config ${RC_FILE}. Add manually:"
    echo "     eval \"\$(secretguard hook ${HOOK_SHELL})\""
  elif [ -e "$RC_FILE" ] && { [ ! -r "$RC_FILE" ] || [ ! -w "$RC_FILE" ]; }; then
    echo "⚠️ Shell config ${RC_FILE} is not readable/writable; skipping hook modification. Add manually:"
    echo "     eval \"\$(secretguard hook ${HOOK_SHELL})\""
  elif [ -f "$RC_FILE" ] && grep -qF "secretguard hook ${HOOK_SHELL}" "$RC_FILE"; then
    echo "ℹ️ SecretGuard hook already present in ${RC_FILE} (preserved)."
  else
    if [ -s "$RC_FILE" ] && [ "$(tail -c 1 "$RC_FILE" | wc -l)" -eq 0 ]; then
      printf '\n' >> "$RC_FILE"
    fi
    printf 'eval "$(secretguard hook %s)"\n' "$HOOK_SHELL" >> "$RC_FILE"
    echo "✅ Added SecretGuard hook to ${RC_FILE}"
  fi
fi

echo ""
echo "🎉 SecretGuard is ready! Restart your terminal or run:"
echo "   source ~/.zshrc (or source ~/.bashrc)"
