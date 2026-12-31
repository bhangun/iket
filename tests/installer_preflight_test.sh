#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../scripts/install.sh
source "$SCRIPT_DIR/../scripts/install.sh"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT
CONFIG_DIR="$tmp_dir/config"
CLI_ONLY=false

expect_failure() {
    if validate_bootstrap_password >/dev/null 2>&1; then
        echo "expected bootstrap validation to fail" >&2
        exit 1
    fi
}

unset IKET_ADMIN_PASSWORD || true
expect_failure
IKET_ADMIN_PASSWORD="short"
expect_failure
IKET_ADMIN_PASSWORD=$'valid-password-with\nnewline'
expect_failure

IKET_ADMIN_PASSWORD='valid-password-12345'
validate_bootstrap_password

CLI_ONLY=true
unset IKET_ADMIN_PASSWORD || true
validate_bootstrap_password

CLI_ONLY=false
mkdir -p "$CONFIG_DIR"
: > "$CONFIG_DIR/config.yaml"
unset IKET_ADMIN_PASSWORD || true
validate_bootstrap_password

echo "installer preflight validation tests passed"
