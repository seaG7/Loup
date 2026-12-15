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
  VERSION=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
  if [ -z "$VERSION" ]; then
    echo "loup install: could not resolve latest release tag (set LOUP_VERSION=vX.Y.Z or build with go install)" >&2
    exit 1
  fi
fi

ARCHIVE="loup_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ARCHIVE}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && grep "  ${ARCHIVE}\$" checksums.txt | sha256sum -c -)
elif command -v shasum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && grep "  ${ARCHIVE}\$" checksums.txt | shasum -a 256 -c -)
else
  echo "loup install: sha256sum or shasum is required to verify download integrity" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR" loup
mv "${TMP_DIR}/loup" "${INSTALL_DIR}/loup"
chmod +x "${INSTALL_DIR}/loup"

echo "Installed loup (${VERSION}) to ${INSTALL_DIR}/loup"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
