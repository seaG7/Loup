#!/usr/bin/env sh
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT_PATH=${1:-"${HOME}/.local/bin/loup"}
MAX_BYTES=${LOUP_MAX_BIN_BYTES:-28311552}
BUILD_TAGS=$(tr -d '\r\n' < "${REPO_ROOT}/scripts/build-tags.txt")

mkdir -p "$(dirname -- "${OUT_PATH}")"
(
  cd "${REPO_ROOT}"
  CGO_ENABLED=0 go build -tags "${BUILD_TAGS}" -trimpath \
    -gcflags="github.com/seaG7/Loup/cmd/...=-l" \
    -gcflags="net/...=-l" \
    -gcflags="crypto/...=-l" \
    -gcflags="vendor/...=-l" \
    -gcflags="encoding/...=-l" \
    -gcflags="go/...=-l" \
    -gcflags="github.com/yuin/...=-l" \
    -gcflags="github.com/odvcencio/gotreesitter/...=-l" \
    -ldflags="-s -w -buildid= -X main.version=dev" -o "${OUT_PATH}" ./cmd/loup
)

SIZE_BYTES=$(wc -c < "${OUT_PATH}" | tr -d ' ')
SIZE_MB=$(awk "BEGIN { printf \"%.2f\", ${SIZE_BYTES} / 1048576 }")
echo "Built ${OUT_PATH} (${SIZE_MB} MB)"
if [ "${SIZE_BYTES}" -gt "${MAX_BYTES}" ]; then
  echo "ERROR: binary size ${SIZE_BYTES} bytes exceeds limit ${MAX_BYTES} bytes" >&2
  exit 1
fi
