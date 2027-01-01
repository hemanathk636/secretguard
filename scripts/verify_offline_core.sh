#!/usr/bin/env bash
# SecretGuard P1 Restricted-Network Core Verification (Linux)
#
# Executes selected core local CLI workflows inside an isolated Linux network
# namespace (`unshare -rn`) using synthetic credentials and a disposable
# SECRETGUARD_DIR.
#
# Exit codes:
#   0 = all exercised offline core workflows passed with zero synthetic secret leakage
#   1 = application failure or synthetic secret leakage
#   2 = invalid arguments / missing binary
#   3 = environment limitation (unshare -rn unavailable or disallowed; NEVER silently skipped)
set -euo pipefail

BIN="${1:-}"
if [ -z "$BIN" ] || [ ! -f "$BIN" ] || [ ! -x "$BIN" ]; then
  echo "ERROR: Usage: $0 /path/to/executable/secretguard" >&2
  exit 2
fi

if ! command -v unshare >/dev/null 2>&1; then
  echo "ENV_UNAVAILABLE: 'unshare' is not installed; cannot isolate network namespace." >&2
  exit 3
fi

# Probe whether unprivileged user+net namespace isolation is allowed in this host.
if ! unshare -rn true >/dev/null 2>&1; then
  echo "ENV_UNAVAILABLE: 'unshare -rn' is not permitted in this environment." >&2
  exit 3
fi

BIN_ABS="$(readlink -f "$BIN")"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/sg-offline-check-XXXXXX")"
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

export SECRETGUARD_DIR="$TMP_ROOT/sg-state"
mkdir -p "$SECRETGUARD_DIR" "$TMP_ROOT/clean" "$TMP_ROOT/leaky"
chmod 700 "$SECRETGUARD_DIR"
unset SECRETGUARD_VAULT_PATH SECRETGUARD_MASTER_KEY_PATH

# Runtime-assembled synthetic AWS-shaped credential (never stored literally).
SYNTH_KEY="AKIA""9X8W7V6U5T4S3R2Q"
printf 'SAFE_KEY=hello_world\n' > "$TMP_ROOT/clean/app.env"
printf 'AWS_ACCESS_KEY_ID=%s\n' "$SYNTH_KEY" > "$TMP_ROOT/leaky/app.env"

echo "[1/4] Running 'secretguard doctor' inside unshare -rn..."
unshare -rn "$BIN_ABS" doctor > "$TMP_ROOT/doctor.out" 2>&1 || {
  echo "FAIL: 'doctor' failed inside isolated network namespace." >&2
  exit 1
}

echo "[2/4] Running 'secretguard scan' on clean dir inside unshare -rn..."
unshare -rn "$BIN_ABS" scan "$TMP_ROOT/clean" > "$TMP_ROOT/scan_clean.out" 2>&1 || {
  echo "FAIL: 'scan' on clean fixture failed inside isolated network namespace." >&2
  exit 1
}

echo "[3/4] Running 'secretguard scan' on synthetic leaky dir inside unshare -rn..."
set +e
unshare -rn "$BIN_ABS" scan "$TMP_ROOT/leaky" > "$TMP_ROOT/scan_leaky.out" 2>&1
LEAK_RC=$?
set -e
if [ "$LEAK_RC" -ne 1 ]; then
  echo "FAIL: expected exit code 1 for synthetic secret scan, got $LEAK_RC." >&2
  exit 1
fi
if grep -qF "$SYNTH_KEY" "$TMP_ROOT/scan_leaky.out"; then
  echo "FAIL: raw synthetic credential appeared in scan output." >&2
  exit 1
fi

echo "[4/4] Running 'secretguard vault list' inside unshare -rn..."
unshare -rn "$BIN_ABS" vault list > "$TMP_ROOT/vault_list.out" 2>&1 || {
  echo "FAIL: 'vault list' failed inside isolated network namespace." >&2
  exit 1
}

echo "PASS: offline core workflows succeeded under unshare -rn (synthetic key absent from output)."
echo "NOTE: This proves the exercised commands completed without external network access;"
echo "      it does NOT prove the entire application contains zero network code."
