#!/usr/bin/env bash
set -euo pipefail

VERSION="v1.0.0"
EXPECTED_REPO="hemanathk636/secretguard"
EXPECTED_SIGNER_WORKFLOW="hemanathk636/secretguard/.github/workflows/release.yml"
BUILD_FROM_SOURCE="${INPUT_BUILD_FROM_SOURCE:-false}"
RUNNER_TEMP_DIR="${RUNNER_TEMP:-/tmp}"
INSTALL_DIR="${RUNNER_TEMP_DIR}/secretguard-bin"

WORK_DIR="$(mktemp -d "${RUNNER_TEMP_DIR}/sg-action-XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

mkdir -p "$INSTALL_DIR"

build_from_source() {
  if ! command -v cargo >/dev/null 2>&1; then
    echo "::error::Cargo is required to build SecretGuard from source."
    exit 1
  fi
  local action_dir
  action_dir="${GITHUB_ACTION_PATH:-$(cd "$(dirname "$0")/.." && pwd)}"
  (cd "$action_dir" && cargo build --release --locked)
  if [ -f "${action_dir}/target/release/secretguard.exe" ]; then
    cp "${action_dir}/target/release/secretguard.exe" "$INSTALL_DIR/"
  elif [ -f "${action_dir}/target/release/secretguard" ]; then
    cp "${action_dir}/target/release/secretguard" "$INSTALL_DIR/"
    chmod +x "$INSTALL_DIR/secretguard"
  else
    echo "::error::Built binary not found in ${action_dir}/target/release/"
    exit 1
  fi
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  else
    echo "::error::Neither sha256sum nor shasum is available to verify archive integrity." >&2
    return 1
  fi
}

if [ "$BUILD_FROM_SOURCE" = "true" ]; then
  echo "Building SecretGuard from source (explicit build-from-source=true)..."
  build_from_source
elif [ "$BUILD_FROM_SOURCE" != "false" ]; then
  echo "::error::Invalid build-from-source input (expected 'true' or 'false')."
  exit 1
else
  OS="$(uname -s)"
  ARCH="$(uname -m)"
  case "$OS" in
    Linux)
      TARBALL="secretguard-x86_64-unknown-linux-gnu.tar.gz"
      ;;
    Darwin)
      if [ "$ARCH" = "arm64" ]; then
        TARBALL="secretguard-aarch64-apple-darwin.tar.gz"
      else
        TARBALL="secretguard-x86_64-apple-darwin.tar.gz"
      fi
      ;;
    MINGW*|MSYS*|CYGWIN*)
      TARBALL="secretguard-x86_64-pc-windows-msvc.zip"
      ;;
    *)
      echo "::error::Unsupported runner OS: $OS"
      exit 1
      ;;
  esac

  RELEASE_BASE="${SECRETGUARD_RELEASE_BASE_URL:-https://github.com/${EXPECTED_REPO}/releases/download}"
  case "$RELEASE_BASE" in
    https://*) ;;
    *)
      echo "::error::Release base URL must use https://; failing closed." >&2
      exit 1
      ;;
  esac
  RELEASE_URL="${RELEASE_BASE}/${VERSION}"
  DOWNLOAD_FILE="${WORK_DIR}/${TARBALL}"
  CHECKSUM_FILE="${WORK_DIR}/${TARBALL}.sha256"
  CURL_ERR="${WORK_DIR}/curl.err"

  if ! command -v curl >/dev/null 2>&1; then
    echo "::error::curl is required to download release artifacts."
    exit 1
  fi

  HTTP_CODE="$(curl -sS -L --proto '=https' --proto-redir '=https' --tlsv1.2 -w '%{http_code}' -o "$DOWNLOAD_FILE" "${RELEASE_URL}/${TARBALL}" 2>"$CURL_ERR" || echo "000")"
  if [ "$HTTP_CODE" != "200" ]; then
    echo "::error::Failed to download release archive ${TARBALL} (HTTP ${HTTP_CODE}); failing closed (silent fallback prohibited)." >&2
    exit 1
  else
    CS_CODE="$(curl -sS -L --proto '=https' --proto-redir '=https' --tlsv1.2 -w '%{http_code}' -o "$CHECKSUM_FILE" "${RELEASE_URL}/${TARBALL}.sha256" 2>"$CURL_ERR" || echo "000")"
    if [ "$CS_CODE" != "200" ] || [ ! -s "$CHECKSUM_FILE" ]; then
      echo "::error::Missing or unavailable SHA-256 checksum file (HTTP ${CS_CODE}); failing closed."
      exit 1
    fi

    CLEAN_CHECKSUM="$(tr -d '\r' < "$CHECKSUM_FILE")"
    LINE_COUNT="$(printf '%s\n' "$CLEAN_CHECKSUM" | grep -c . || true)"
    if [ "$LINE_COUNT" -ne 1 ]; then
      echo "::error::Malformed or ambiguous SHA-256 checksum file (expected 1 line, got ${LINE_COUNT}); failing closed."
      exit 1
    fi

    # Strict format: 64 hex chars + whitespace + optional '*' + exact TARBALL filename
    TARBALL_RE="${TARBALL//./\\.}"
    if ! printf '%s\n' "$CLEAN_CHECKSUM" | grep -Eq "^[0-9a-fA-F]{64}[[:space:]]+\*?${TARBALL_RE}$"; then
      echo "::error::Invalid SHA-256 checksum line format or filename mismatch; failing closed."
      exit 1
    fi

    EXPECTED_SHA="$(printf '%s\n' "$CLEAN_CHECKSUM" | awk '{print tolower($1)}')"
    ACTUAL_SHA="$(compute_sha256 "$DOWNLOAD_FILE")"
    if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
      echo "::error::SHA-256 checksum mismatch for ${TARBALL}; failing closed."
      exit 1
    fi

    if ! command -v gh >/dev/null 2>&1; then
      echo "::error::GitHub CLI (gh) is required for SLSA/Sigstore provenance verification; failing closed."
      exit 1
    fi

    if ! gh attestation verify "$DOWNLOAD_FILE" \
      --repo "$EXPECTED_REPO" \
      --signer-workflow "$EXPECTED_SIGNER_WORKFLOW" \
      --source-ref "refs/tags/${VERSION}" \
      --deny-self-hosted-runners >/dev/null 2>&1; then
      echo "::error::SLSA/Sigstore provenance verification failed for ${TARBALL}; failing closed."
      exit 1
    fi

    if [[ "$TARBALL" == *.zip ]]; then
      unzip -q "$DOWNLOAD_FILE" -d "$INSTALL_DIR"
    else
      tar -xzf "$DOWNLOAD_FILE" -C "$INSTALL_DIR"
    fi
  fi
fi

if [ -n "${GITHUB_PATH:-}" ]; then
  echo "$INSTALL_DIR" >> "$GITHUB_PATH"
fi
export PATH="$INSTALL_DIR:$PATH"
secretguard --help >/dev/null
echo "SecretGuard ${VERSION} ready and verified."
