#!/usr/bin/env sh
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT_PATH=${1:-"${HOME}/.local/bin/loup"}
MAX_BYTES=${LOUP_MAX_BIN_BYTES:-26214400}
BUILD_TAGS=$(tr -d '\r\n' < "${REPO_ROOT}/scripts/build-tags.txt")

OUT_DIR=$(dirname -- "${OUT_PATH}")
mkdir -p "${OUT_DIR}"
STAGE_PATH=$(mktemp "${OUT_DIR}/.loup-build.XXXXXX")
trap 'rm -f "${STAGE_PATH}"' EXIT

(
  cd "${REPO_ROOT}"
  GIT_VER=$(git describe --tags --always --dirty 2>/dev/null | sed 's/^v//' || true)
  LDFLAGS="-s -w -buildid="
  if [ -n "${GIT_VER}" ]; then
    LDFLAGS="${LDFLAGS} -X main.version=${GIT_VER}"
  fi
  CGO_ENABLED=0 go build -tags "${BUILD_TAGS}" -trimpath \
    -gcflags="github.com/seaG7/Loup/cmd/...=-l" \
    -gcflags="net/...=-l" \
    -gcflags="crypto/...=-l" \
    -gcflags="vendor/...=-l" \
    -gcflags="encoding/...=-l" \
    -gcflags="go/...=-l" \
    -gcflags="github.com/yuin/...=-l" \
    -gcflags="github.com/odvcencio/gotreesitter/...=-l" \
    -ldflags="${LDFLAGS}" -o "${STAGE_PATH}" ./cmd/loup
)

chmod 0755 "${STAGE_PATH}"
mv -f "${STAGE_PATH}" "${OUT_PATH}"

SIZE_BYTES=$(wc -c < "${OUT_PATH}" | tr -d ' ')
SIZE_MB=$(awk "BEGIN { printf \"%.2f\", ${SIZE_BYTES} / 1048576 }")
case "${OUT_PATH}" in
  */*) RUN_BIN="${OUT_PATH}" ;;
  *) RUN_BIN="./${OUT_PATH}" ;;
esac
VER=$("${RUN_BIN}" version || true)
echo "Built ${VER} -> ${OUT_PATH} (${SIZE_MB} MB)"
echo "Existing Loup repos: run 'loup init --upgrade' to remove deprecated artifacts and refresh hooks/skills/configs."
if [ "${SIZE_BYTES}" -gt "${MAX_BYTES}" ]; then
  echo "ERROR: binary size ${SIZE_BYTES} bytes exceeds limit ${MAX_BYTES} bytes" >&2
  exit 1
fi
