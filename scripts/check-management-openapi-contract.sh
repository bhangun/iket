#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

WEBSITE_DIR="${IKET_WEBSITE_DIR:-../iket-website}"
SPEC_PATH="${IKET_MANAGEMENT_OPENAPI_SPEC:-$WEBSITE_DIR/assets/openapi/management-api.openapi.yaml}"
SOURCE_PATH="${IKET_MANAGEMENT_ROUTE_SOURCE:-pkg/api/management_routing.go}"
BASE_PREFIX="${IKET_MANAGEMENT_API_BASE_PREFIX:-/api/v1}"
REPORT_DIR="${IKET_CONTRACT_REPORT_DIR:-/tmp/iket-openapi-contract}"
MAX_GENERIC_SUCCESS_RESPONSES="${IKET_OPENAPI_MAX_GENERIC_SUCCESS_RESPONSES:-0}"
MAX_GENERIC_REQUEST_BODIES="${IKET_OPENAPI_MAX_GENERIC_REQUEST_BODIES:-0}"
export GOCACHE="${GOCACHE:-${TMPDIR:-/tmp}/iket-go-build-cache}"

if [[ ! -f "$SPEC_PATH" ]]; then
  echo "missing management OpenAPI spec: $SPEC_PATH" >&2
  echo "Set IKET_WEBSITE_DIR or IKET_MANAGEMENT_OPENAPI_SPEC to the website checkout/spec path." >&2
  exit 1
fi

if [[ ! -f "$SOURCE_PATH" ]]; then
  echo "missing management route source: $SOURCE_PATH" >&2
  echo "Set IKET_MANAGEMENT_ROUTE_SOURCE to the Go file that registers management routes." >&2
  exit 1
fi

mkdir -p "$REPORT_DIR"
mkdir -p "$GOCACHE"

echo "Linting management OpenAPI contract..."
go run ./cmd/iket-cli openapi lint \
  --input "$SPEC_PATH" \
  --format json \
  --output "$REPORT_DIR/management-openapi-lint.json"

echo "Checking management OpenAPI route drift..."
go run ./cmd/iket-cli openapi route-check \
  --input "$SPEC_PATH" \
  --source "$SOURCE_PATH" \
  --base-prefix "$BASE_PREFIX" \
  --format json \
  --output "$REPORT_DIR/management-openapi-route-check.json"

echo "Writing management OpenAPI coverage report..."
coverage_args=(
  openapi coverage
  --input "$SPEC_PATH"
  --format json
  --output "$REPORT_DIR/management-openapi-coverage.json"
)
if [[ -n "$MAX_GENERIC_SUCCESS_RESPONSES" ]]; then
  coverage_args+=(--max-generic-success-responses "$MAX_GENERIC_SUCCESS_RESPONSES")
fi
if [[ -n "$MAX_GENERIC_REQUEST_BODIES" ]]; then
  coverage_args+=(--max-generic-request-bodies "$MAX_GENERIC_REQUEST_BODIES")
fi
go run ./cmd/iket-cli "${coverage_args[@]}"

echo "Management OpenAPI contract OK"
echo "Reports written to $REPORT_DIR"
