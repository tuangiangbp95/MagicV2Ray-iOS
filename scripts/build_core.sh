#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="$ROOT_DIR/Core/xray-decoy-ios"
OUT_FW="$ROOT_DIR/Frameworks/LibXray.xcframework"
TARGET_PLATFORMS="${GOMOBILE_TARGETS:-ios,iossimulator}"

mkdir -p "$ROOT_DIR/Frameworks"

pushd "$CORE_DIR" >/dev/null
echo "[1/4] Resolving Go dependencies..."
if [ ! -f go.sum ]; then
    go get \
        github.com/xtls/xray-core@latest \
        gvisor.dev/gvisor@v0.0.0-20260122175437-89a5d21be8f0 \
        golang.org/x/sys@latest \
        golang.org/x/mobile@latest
fi
go mod tidy

echo "[2/4] Running Go unit tests..."
go test -v ./...

echo "[3/4] Checking gomobile & gobind..."
export PATH="$(go env GOPATH)/bin:$PATH"
if ! command -v gomobile >/dev/null 2>&1 || ! command -v gobind >/dev/null 2>&1; then
    go install golang.org/x/mobile/cmd/gomobile@latest
    go install golang.org/x/mobile/cmd/gobind@latest
    gomobile init
fi

echo "[4/4] Building LibXray.xcframework ($TARGET_PLATFORMS)..."
rm -rf "$OUT_FW"
gomobile bind -v \
    -target="$TARGET_PLATFORMS" \
    -iosversion=15.0 \
    -ldflags="-s -w" \
    -o "$OUT_FW" \
    .
popd >/dev/null

echo "Generated LibXray headers:"
ls -la "$OUT_FW"/ios-arm64/*.framework/Headers/ || true

echo "Done: $OUT_FW"
