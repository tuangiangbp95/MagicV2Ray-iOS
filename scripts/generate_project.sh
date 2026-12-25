#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

"$ROOT_DIR/scripts/build_core.sh"

if ! command -v xcodegen >/dev/null 2>&1; then
    echo "Error: xcodegen not installed. Install via: brew install xcodegen" >&2
    exit 1
fi

pushd "$ROOT_DIR" >/dev/null
xcodegen generate
echo "Generated: $ROOT_DIR/MagicV2Ray.xcodeproj"
popd >/dev/null
