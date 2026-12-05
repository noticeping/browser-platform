#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
QUICK=0
TEMP_GO_CACHE=""
TEMP_GO_GOPATH=""
TEMP_BUILD_DIR=""

if [ "$#" -gt 1 ]; then
  echo "Usage: $0 [--quick]" >&2
  exit 2
fi
if [ "${1:-}" = "--quick" ]; then
  QUICK=1
fi
if [ "$#" -eq 1 ] && [ "$QUICK" -eq 0 ]; then
  echo "Usage: $0 [--quick]" >&2
  exit 2
fi

cleanup() {
  if [ -n "$TEMP_BUILD_DIR" ]; then
    rm -rf -- "$TEMP_BUILD_DIR"
    TEMP_BUILD_DIR=""
  fi
  if [ -n "$TEMP_GO_CACHE" ]; then
    rm -rf -- "$TEMP_GO_CACHE"
    TEMP_GO_CACHE=""
  fi
  if [ -n "$TEMP_GO_GOPATH" ]; then
    chmod -R u+w -- "$TEMP_GO_GOPATH" 2>/dev/null || true
    rm -rf -- "$TEMP_GO_GOPATH"
    TEMP_GO_GOPATH=""
  fi
}

trap cleanup EXIT

find_go() {
  if [ -n "${GO_BIN:-}" ]; then
    printf '%s\n' "$GO_BIN"
    return
  fi
  command -v go
}

check_shell_syntax() {
  cd "$ROOT_DIR"
  bash -n scripts/*.sh
}

check_javascript_syntax() {
  cd "$ROOT_DIR"
  node --check v3/internal/uikit/assets/uikit.js
  node --check v3/internal/viewwidget/collab_widget.js
  node --check v3/internal/viewwidget/cred_widget.js
}

check_docs_hygiene() {
  cd "$ROOT_DIR"
  local subdirs count
  subdirs=$(find docs -mindepth 1 -type d)
  if [ -n "$subdirs" ]; then
    echo "docs hygiene failed: subdirectories forbidden in docs/: $subdirs" >&2
    exit 1
  fi
  count=$(find docs -maxdepth 1 -name '*.md' | wc -l | tr -d ' ')
  if [ "$count" -gt 8 ]; then
    echo "docs hygiene failed: expected <= 8 markdown files in docs/, got $count" >&2
    exit 1
  fi
  if grep -En '^202[0-9]-[0-9]{2}-[0-9]{2}\b' docs/README.md docs/architecture.md docs/engines.md docs/automation-and-ui.md docs/operations.md docs/packages-and-sizing.md docs/roadmap.md >/dev/null 2>&1; then
    echo "docs hygiene failed: date diary lines are forbidden in evergreen docs" >&2
    exit 1
  fi
}

run_v3_checks() {
  local go_bin default_cache default_modcache
  go_bin=$(find_go)
  default_cache=$("$go_bin" env GOCACHE)
  if [ ! -d "$default_cache" ] || [ ! -w "$default_cache" ]; then
    TEMP_GO_CACHE=$(mktemp -d /tmp/bp-ci-gocache.XXXXXX)
    export GOCACHE="$TEMP_GO_CACHE"
  fi
  default_modcache=$("$go_bin" env GOMODCACHE)
  if [ ! -d "$default_modcache" ] || [ ! -w "$default_modcache" ]; then
    if [ -n "${BP_CI_GOPATH:-}" ]; then
      export GOPATH="$BP_CI_GOPATH"
    else
      TEMP_GO_GOPATH=$(mktemp -d /tmp/bp-ci-gopath.XXXXXX)
      export GOPATH="$TEMP_GO_GOPATH"
    fi
    export GOMODCACHE="${GOPATH}/pkg/mod"
    mkdir -p "$GOMODCACHE"
  fi
  cd "${ROOT_DIR}/v3"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go_bin" vet ./...
  CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 "$go_bin" vet ./...
  CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 "$go_bin" vet ./...
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 "$go_bin" vet ./...
  CGO_ENABLED=0 "$go_bin" test -count=1 ./...
  if [ "$QUICK" -eq 0 ]; then
    TEMP_BUILD_DIR=$(mktemp -d /tmp/bp-ci-bins.XXXXXX)
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-node-linux" ./cmd/bp-node
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-center-linux" ./cmd/bp-center
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-display-linux" ./cmd/bp-display
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-selkies-linux" ./cmd/bp-selkies
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-relay-linux" ./cmd/bp-relay
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-worker-linux" ./cmd/bp-worker
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-node-linux-arm64" ./cmd/bp-node
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-center-linux-arm64" ./cmd/bp-center
    CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-node-darwin" ./cmd/bp-node
    CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-center-darwin-arm64" ./cmd/bp-center
    CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-node-darwin-amd64" ./cmd/bp-node
    CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-center-darwin-amd64" ./cmd/bp-center
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-node-windows-amd64.exe" ./cmd/bp-node
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 "$go_bin" build -trimpath -o "${TEMP_BUILD_DIR}/bp-center-windows-amd64.exe" ./cmd/bp-center
  fi
  python3 -c '
import pathlib, re, sys
bad = []
for p in sorted(pathlib.Path(".").rglob("*.go")):
    text = re.sub(r"//.*|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|`[^`]*`", "", p.read_text())
    if re.search(r"\b(else|any)\b", text):
        bad.append(str(p))
if bad:
    print("v3 zero-else/zero-any gate failed in:", ", ".join(bad), file=sys.stderr)
    sys.exit(1)
'
}

cd "$ROOT_DIR"
if [ "$QUICK" -eq 1 ]; then
  check_shell_syntax
  check_docs_hygiene
  check_javascript_syntax
  npm run verify-notes
  run_v3_checks
  echo "CI_CHECK_QUICK_PASS"
  exit 0
fi

git diff --check
check_shell_syntax
check_docs_hygiene
check_javascript_syntax
npm run verify-notes
run_v3_checks
echo "CI_CHECK_PASS"
