#!/usr/bin/env sh
set -eu

REPO="seaG7/Loup"
INSTALL_DIR="${LOUP_INSTALL_DIR:-${HOME}/.local/bin}"
VERSION="${LOUP_VERSION:-latest}"

OS_RAW=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS_RAW" in
  linux*) OS="linux" ;;
  darwin*) OS="darwin" ;;
  *) echo "loup install: unsupported OS '$OS_RAW'" >&2; exit 1 ;;
esac

ARCH_RAW=$(uname -m)
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "loup install: unsupported architecture '$ARCH_RAW'" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  # Resolve latest tag via HTTPS redirect (-L follows 302 without hitting GitHub API 60 req/hr limit!)
  FINAL_URL=$(curl -fsSIL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" || true)
  case "$FINAL_URL" in
    *"/releases/tag/"*)
      VERSION="${FINAL_URL##*/releases/tag/}"
      VERSION="${VERSION%%\?*}"
      VERSION="${VERSION%%#*}"
      VERSION="${VERSION%/}"
      ;;
    *) VERSION="" ;;
  esac
  if [ -z "$VERSION" ]; then
    echo "loup install: could not resolve latest release tag (set LOUP_VERSION=vX.Y.Z or build slim binary via scripts/build-local.sh)" >&2
    exit 1
  fi
fi

# Validate release version tag strictly before constructing download URLs
if ! printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'; then
  echo "loup install: invalid LOUP_VERSION '$VERSION' (expected vX.Y.Z)" >&2
  exit 1
fi

ARCHIVE="loup_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR=$(mktemp -d)
STAGED_BIN=""
trap 'rm -rf "$TMP_DIR"; [ -n "${STAGED_BIN:-}" ] && rm -f "$STAGED_BIN"' EXIT

echo "Downloading ${ARCHIVE}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

# Fail-closed exact-match SHA-256 verification (strips CRLF and supports both `hash  file` and `hash *file`)
EXPECTED_HASH=$(awk -v target="$ARCHIVE" '{ sub(/\r$/, ""); if ($2 == target || $2 == "*"target) { print tolower($1); exit } }' "${TMP_DIR}/checksums.txt")
if ! printf '%s\n' "$EXPECTED_HASH" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "loup install: valid SHA-256 checksum entry for '${ARCHIVE}' not found in checksums.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_HASH=$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{ print tolower($1) }')
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_HASH=$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print tolower($1) }')
else
  echo "loup install: sha256sum or shasum is required to verify download integrity" >&2
  exit 1
fi

if ! printf '%s\n' "$ACTUAL_HASH" | grep -Eq '^[0-9a-f]{64}$' || [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
  echo "loup install: SHA-256 mismatch for ${ARCHIVE} (expected ${EXPECTED_HASH}, got ${ACTUAL_HASH})" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR" loup
# Stage inside INSTALL_DIR so rename into place is atomic on the same filesystem
STAGED_BIN=$(mktemp "${INSTALL_DIR}/.loup.XXXXXX")
cp "${TMP_DIR}/loup" "$STAGED_BIN"
chmod 0755 "$STAGED_BIN"
mv -f "$STAGED_BIN" "${INSTALL_DIR}/loup"
STAGED_BIN=""

echo "Installed loup (${VERSION}) to ${INSTALL_DIR}/loup"
echo "Existing Loup repos: run 'loup init --upgrade' to remove deprecated artifacts and refresh hooks/skills/configs."
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
