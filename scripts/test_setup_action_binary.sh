#!/usr/bin/env bash
set -euo pipefail

SCRIPT_UNDER_TEST="$(cd "$(dirname "$0")" && pwd)/setup_action_binary.sh"
TEST_ROOT="$(mktemp -d "/tmp/sg-action-test-XXXXXX")"
trap 'rm -rf "$TEST_ROOT"' EXIT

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
  *)
    echo "Unsupported OS for test_setup_action_binary.sh: $OS" >&2
    exit 1
    ;;
esac
FIXTURE_DIR="${TEST_ROOT}/fixtures"
mkdir -p "$FIXTURE_DIR/src"

# Build a synthetic dummy `secretguard` executable inside a valid tar.gz fixture
cat > "$FIXTURE_DIR/src/secretguard" << 'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "--help" ]; then
  echo "synthetic secretguard"
  exit 0
fi
exit 0
EOF
chmod +x "$FIXTURE_DIR/src/secretguard"
tar -czf "${FIXTURE_DIR}/${TARBALL}" -C "$FIXTURE_DIR/src" secretguard
if command -v sha256sum >/dev/null 2>&1; then
  VALID_SHA="$(sha256sum "${FIXTURE_DIR}/${TARBALL}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  VALID_SHA="$(shasum -a 256 "${FIXTURE_DIR}/${TARBALL}" | awk '{print $1}')"
else
  echo "Neither sha256sum nor shasum found" >&2
  exit 1
fi
printf '%s  %s\n' "$VALID_SHA" "$TARBALL" > "${FIXTURE_DIR}/${TARBALL}.sha256"

run_case() {
  local name="$1"
  local expect_rc="$2"
  local setup_fn="$3"

  local case_dir="${TEST_ROOT}/case_${name}"
  local mock_bin="${case_dir}/mock_bin"
  local runner_tmp="${case_dir}/runner_tmp"
  local work_cwd="${case_dir}/cwd"
  mkdir -p "$mock_bin" "$runner_tmp" "$work_cwd"

  # Default mock cargo that records if it was ever invoked
  cat > "${mock_bin}/cargo" << EOF
#!/usr/bin/env bash
touch "${case_dir}/cargo_called"
mkdir -p target/release
cp "${FIXTURE_DIR}/src/secretguard" target/release/secretguard
EOF
  chmod +x "${mock_bin}/cargo"

  export TEST_CASE_DIR="$case_dir"
  export TEST_MOCK_BIN="$mock_bin"
  export TEST_RUNNER_TMP="$runner_tmp"
  export TEST_WORK_CWD="$work_cwd"
  export INPUT_BUILD_FROM_SOURCE="false"

  "$setup_fn"

  set +e
  (
    cd "$work_cwd"
    export RUNNER_TEMP="$runner_tmp"
    export PATH="${mock_bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    bash "$SCRIPT_UNDER_TEST"
  ) > "${case_dir}/stdout.log" 2> "${case_dir}/stderr.log"
  local rc=$?
  set -e

  if [ "$rc" -ne "$expect_rc" ]; then
    echo "FAIL [$name]: expected exit $expect_rc, got $rc"
    cat "${case_dir}/stdout.log"
    cat "${case_dir}/stderr.log"
    exit 1
  fi

  # Verify no leftover sg-action-* temp dirs
  if find "$runner_tmp" -maxdepth 1 -name 'sg-action-*' | grep -q .; then
    echo "FAIL [$name]: leftover sg-action-* temp dir in $runner_tmp"
    exit 1
  fi
  echo "PASS [$name]"
}

write_mock_curl() {
  local archive_code="$1"
  local archive_src="$2"
  local cs_code="$3"
  local cs_src="$4"
  cat > "${TEST_MOCK_BIN}/curl" << EOF
#!/usr/bin/env bash
out=""
url=""
saw_proto=0
saw_proto_redir=0
saw_tls12=0
while [ \$# -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    -w) shift 2 ;;
    --proto)
      [ "\$2" = "=https" ] && saw_proto=1
      shift 2
      ;;
    --proto-redir)
      [ "\$2" = "=https" ] && saw_proto_redir=1
      shift 2
      ;;
    --tlsv1.2)
      saw_tls12=1
      shift
      ;;
    -*) shift ;;
    *) url="\$1"; shift ;;
  esac
done
if [ "\$saw_proto" -ne 1 ] || [ "\$saw_proto_redir" -ne 1 ] || [ "\$saw_tls12" -ne 1 ]; then
  echo "mock curl missing required --proto '=https' --proto-redir '=https' --tlsv1.2" >&2
  exit 99
fi
if [[ "\$url" == *.sha256 ]]; then
  if [ -n "$cs_src" ] && [ -f "$cs_src" ]; then
    cp "$cs_src" "\$out"
  fi
  printf '%s' "$cs_code"
else
  if [ -n "$archive_src" ] && [ -f "$archive_src" ]; then
    cp "$archive_src" "\$out"
  fi
  printf '%s' "$archive_code"
fi
EOF
  chmod +x "${TEST_MOCK_BIN}/curl"
}

write_mock_gh_strict() {
  local expect_repo="$1"
  local expect_ref="$2"
  local force_rc="${3:-0}"
  cat > "${TEST_MOCK_BIN}/gh" << EOF
#!/usr/bin/env bash
if [ "\$1" != "attestation" ] || [ "\$2" != "verify" ]; then
  exit 1
fi
repo=""
workflow=""
source_ref=""
deny_self=0
while [ \$# -gt 0 ]; do
  case "\$1" in
    --repo) repo="\$2"; shift 2 ;;
    --signer-workflow) workflow="\$2"; shift 2 ;;
    --source-ref) source_ref="\$2"; shift 2 ;;
    --deny-self-hosted-runners) deny_self=1; shift ;;
    *) shift ;;
  esac
done
if [ "$force_rc" -ne 0 ]; then
  exit "$force_rc"
fi
if [ "\$repo" != "$expect_repo" ]; then
  exit 10
fi
if [ "\$workflow" != "hemanathk636/secretguard/.github/workflows/release.yml" ]; then
  exit 11
fi
if [ "\$source_ref" != "$expect_ref" ]; then
  exit 12
fi
if [ "\$deny_self" -ne 1 ]; then
  exit 13
fi
exit 0
EOF
  chmod +x "${TEST_MOCK_BIN}/gh"
}

# 1. Valid archive + valid checksum + valid provenance
case_valid() {
  write_mock_curl 200 "${FIXTURE_DIR}/${TARBALL}" 200 "${FIXTURE_DIR}/${TARBALL}.sha256"
  write_mock_gh_strict "hemanathk636/secretguard" "refs/tags/v1.0.0" 0
}
run_case "valid_archive_and_provenance" 0 case_valid
[ ! -f "${TEST_ROOT}/case_valid_archive_and_provenance/cargo_called" ] || { echo "cargo should not be called on valid download"; exit 1; }

# 2. Corrupted archive -> fail closed, NO fallback
case_corrupt_archive() {
  printf 'corrupted' > "${TEST_CASE_DIR}/bad.tar.gz"
  write_mock_curl 200 "${TEST_CASE_DIR}/bad.tar.gz" 200 "${FIXTURE_DIR}/${TARBALL}.sha256"
  write_mock_gh_strict "hemanathk636/secretguard" "refs/tags/v1.0.0" 0
}
run_case "corrupted_archive" 1 case_corrupt_archive
[ ! -f "${TEST_ROOT}/case_corrupted_archive/cargo_called" ] || { echo "checksum failure must NEVER trigger fallback"; exit 1; }

# 3. Corrupted checksum (wrong hash / multi-line / wrong filename) -> fail closed, NO fallback
case_corrupt_checksum() {
  printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$TARBALL" > "${TEST_CASE_DIR}/bad.sha256"
  write_mock_curl 200 "${FIXTURE_DIR}/${TARBALL}" 200 "${TEST_CASE_DIR}/bad.sha256"
  write_mock_gh_strict "hemanathk636/secretguard" "refs/tags/v1.0.0" 0
}
run_case "corrupted_checksum" 1 case_corrupt_checksum
[ ! -f "${TEST_ROOT}/case_corrupted_checksum/cargo_called" ] || exit 1

case_multiline_checksum() {
  cat "${FIXTURE_DIR}/${TARBALL}.sha256" "${FIXTURE_DIR}/${TARBALL}.sha256" > "${TEST_CASE_DIR}/multi.sha256"
  write_mock_curl 200 "${FIXTURE_DIR}/${TARBALL}" 200 "${TEST_CASE_DIR}/multi.sha256"
  write_mock_gh_strict "hemanathk636/secretguard" "refs/tags/v1.0.0" 0
}
run_case "multiline_checksum" 1 case_multiline_checksum
[ ! -f "${TEST_ROOT}/case_multiline_checksum/cargo_called" ] || exit 1

# 4. Missing checksum (archive 200, checksum 404) -> fail closed, NO fallback
case_missing_checksum() {
  write_mock_curl 200 "${FIXTURE_DIR}/${TARBALL}" 404 ""
  write_mock_gh_strict "hemanathk636/secretguard" "refs/tags/v1.0.0" 0
}
run_case "missing_checksum" 1 case_missing_checksum
[ ! -f "${TEST_ROOT}/case_missing_checksum/cargo_called" ] || exit 1

# 5. HTTP 404 on archive -> fail closed, NO source-build fallback
case_http_404() {
  write_mock_curl 404 "" 404 ""
}
run_case "http_404_fail_closed" 1 case_http_404
[ ! -f "${TEST_ROOT}/case_http_404_fail_closed/cargo_called" ] || { echo "404 must NEVER fall back to source build"; exit 1; }

# 6. HTTP 403 / 500 -> fail closed, NO fallback
case_http_403() {
  write_mock_curl 403 "" 404 ""
}
run_case "http_403" 1 case_http_403
[ ! -f "${TEST_ROOT}/case_http_403/cargo_called" ] || exit 1

case_http_500() {
  write_mock_curl 500 "" 404 ""
}
run_case "http_500" 1 case_http_500
[ ! -f "${TEST_ROOT}/case_http_500/cargo_called" ] || exit 1

# 7. Missing gh verification tool -> fail closed, NO fallback
case_missing_gh() {
  write_mock_curl 200 "${FIXTURE_DIR}/${TARBALL}" 200 "${FIXTURE_DIR}/${TARBALL}.sha256"
  # Create a restricted bin dir with only basic POSIX tools and no gh
  ln -s "$(command -v awk)" "${TEST_MOCK_BIN}/awk"
  ln -s "$(command -v tr)" "${TEST_MOCK_BIN}/tr"
  ln -s "$(command -v grep)" "${TEST_MOCK_BIN}/grep"
  ln -s "$(command -v wc)" "${TEST_MOCK_BIN}/wc"
  ln -s "$(command -v sha256sum)" "${TEST_MOCK_BIN}/sha256sum"
  ln -s "$(command -v mktemp)" "${TEST_MOCK_BIN}/mktemp"
  ln -s "$(command -v rm)" "${TEST_MOCK_BIN}/rm"
  ln -s "$(command -v mkdir)" "${TEST_MOCK_BIN}/mkdir"
  ln -s "$(command -v uname)" "${TEST_MOCK_BIN}/uname"
  # Shadow gh with a non-executable or absent tool by using only TEST_MOCK_BIN in PATH
}
# Test missing gh by running with PATH containing only TEST_MOCK_BIN
case_dir="${TEST_ROOT}/case_missing_gh_isolated"
mkdir -p "${case_dir}/mock_bin" "${case_dir}/runner_tmp" "${case_dir}/cwd"
TEST_CASE_DIR="$case_dir" TEST_MOCK_BIN="${case_dir}/mock_bin" write_mock_curl 200 "${FIXTURE_DIR}/${TARBALL}" 200 "${FIXTURE_DIR}/${TARBALL}.sha256"
for tool in awk tr grep mktemp rm mkdir uname bash cat cp chmod; do
  ln -sf "$(command -v "$tool")" "${case_dir}/mock_bin/${tool}"
done
for hash_tool in sha256sum shasum; do
  if command -v "$hash_tool" >/dev/null 2>&1; then
    ln -sf "$(command -v "$hash_tool")" "${case_dir}/mock_bin/${hash_tool}"
  fi
done
set +e
(
  cd "${case_dir}/cwd"
  export RUNNER_TEMP="${case_dir}/runner_tmp"
  export INPUT_BUILD_FROM_SOURCE="false"
  export PATH="${case_dir}/mock_bin"
  bash "$SCRIPT_UNDER_TEST"
) >/dev/null 2>&1
rc_no_gh=$?
set -e
[ "$rc_no_gh" -ne 0 ] || { echo "FAIL [missing_gh]: expected non-zero exit"; exit 1; }
echo "PASS [missing_gh]"

# 8. Invalid provenance -> fail closed, NO fallback
case_invalid_provenance() {
  write_mock_curl 200 "${FIXTURE_DIR}/${TARBALL}" 200 "${FIXTURE_DIR}/${TARBALL}.sha256"
  write_mock_gh_strict "hemanathk636/secretguard" "refs/tags/v1.0.0" 1
}
run_case "invalid_provenance" 1 case_invalid_provenance
[ ! -f "${TEST_ROOT}/case_invalid_provenance/cargo_called" ] || exit 1

# 9. Wrong repository identity -> fail closed
case_wrong_repo() {
  write_mock_curl 200 "${FIXTURE_DIR}/${TARBALL}" 200 "${FIXTURE_DIR}/${TARBALL}.sha256"
  write_mock_gh_strict "evil/secretguard" "refs/tags/v1.0.0" 0
}
run_case "wrong_repo_identity" 1 case_wrong_repo
[ ! -f "${TEST_ROOT}/case_wrong_repo_identity/cargo_called" ] || exit 1

# 10. Wrong source tag/commit identity -> fail closed
case_wrong_tag() {
  write_mock_curl 200 "${FIXTURE_DIR}/${TARBALL}" 200 "${FIXTURE_DIR}/${TARBALL}.sha256"
  write_mock_gh_strict "hemanathk636/secretguard" "refs/tags/v9.9.9" 0
}
run_case "wrong_source_tag_identity" 1 case_wrong_tag
[ ! -f "${TEST_ROOT}/case_wrong_source_tag_identity/cargo_called" ] || exit 1

# 11. Explicit build-from-source=true -> skips download and builds from source
case_explicit_source() {
  export INPUT_BUILD_FROM_SOURCE="true"
  # Deliberately make curl fail 500 to prove download is skipped
  write_mock_curl 500 "" 500 ""
}
run_case "explicit_build_from_source" 0 case_explicit_source
[ -f "${TEST_ROOT}/case_explicit_build_from_source/cargo_called" ] || exit 1

# 12. Non-HTTPS release base URL -> fail closed before download, NO fallback
case_http_base_url() {
  export SECRETGUARD_RELEASE_BASE_URL="http://127.0.0.1:9/unused"
  write_mock_curl 200 "${FIXTURE_DIR}/${TARBALL}" 200 "${FIXTURE_DIR}/${TARBALL}.sha256"
  write_mock_gh_strict "hemanathk636/secretguard" "refs/tags/v1.0.0" 0
}
run_case "http_base_url_rejected" 1 case_http_base_url
unset SECRETGUARD_RELEASE_BASE_URL
[ ! -f "${TEST_ROOT}/case_http_base_url_rejected/cargo_called" ] || exit 1

echo "ALL_ACTION_INTEGRITY_TESTS_PASSED"
