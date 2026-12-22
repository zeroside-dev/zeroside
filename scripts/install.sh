#!/usr/bin/env sh
set -eu

ZEROSIDE_VERSION="${ZEROSIDE_VERSION:-latest}"
ZEROSIDE_INSTALL_DIR="${ZEROSIDE_INSTALL_DIR:-$HOME/.local/bin}"
ZEROSIDE_REPO="${ZEROSIDE_REPO:-zeroside-dev/zeroside}"

usage() {
  cat <<EOF
zeroside installer

Usage:
  install.sh [options]

Options:
  -h, --help                Show this help message and exit
  --version <VERSION>       Release version/tag to install (default: latest)
  --install-dir <DIR>       Destination directory for binary (default: \$HOME/.local/bin)
  --repo <OWNER/REPO>       GitHub repository (default: zeroside-dev/zeroside)

Environment variables:
  ZEROSIDE_VERSION          Override release version/tag (default: latest)
  ZEROSIDE_INSTALL_DIR      Override installation directory (default: \$HOME/.local/bin)
  ZEROSIDE_REPO             Override GitHub repository (default: zeroside-dev/zeroside)

Examples:
  curl -fsSL https://raw.githubusercontent.com/zeroside-dev/zeroside/main/scripts/install.sh | sh
  ZEROSIDE_VERSION=v0.3.0 ZEROSIDE_INSTALL_DIR=/usr/local/bin sh scripts/install.sh
EOF
}

log() {
  printf '%s\n' "$*" >&2
}

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --version)
      [ "$#" -ge 2 ] || err "--version requires a value"
      ZEROSIDE_VERSION="$2"
      shift 2
      ;;
    --install-dir)
      [ "$#" -ge 2 ] || err "--install-dir requires a value"
      ZEROSIDE_INSTALL_DIR="$2"
      shift 2
      ;;
    --repo)
      [ "$#" -ge 2 ] || err "--repo requires a value"
      ZEROSIDE_REPO="$2"
      shift 2
      ;;
    *)
      err "unknown argument: $1 (run with --help for usage)"
      ;;
  esac
done

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

detect_target() {
  os_raw="$(uname -s)"
  arch_raw="$(uname -m)"

  case "$os_raw" in
    Darwin) os_target="apple-darwin" ;;
    Linux) os_target="unknown-linux-gnu" ;;
    *) err "unsupported operating system: $os_raw (supported: Darwin, Linux)" ;;
  esac

  case "$arch_raw" in
    x86_64|amd64) arch_target="x86_64" ;;
    arm64|aarch64) arch_target="aarch64" ;;
    *) err "unsupported CPU architecture: $arch_raw (supported: x86_64, amd64, arm64, aarch64)" ;;
  esac

  printf '%s-%s' "$arch_target" "$os_target"
}

fetch_to_file() {
  url="$1"
  dest="$2"
  if has_cmd curl; then
    curl -fsSL "$url" -o "$dest"
  elif has_cmd wget; then
    wget -qO "$dest" "$url"
  else
    err "neither curl nor wget was found; please install one and retry"
  fi
}

fetch_stdout() {
  url="$1"
  if has_cmd curl; then
    curl -fsSL "$url"
  elif has_cmd wget; then
    wget -qO- "$url"
  else
    err "neither curl nor wget was found; please install one and retry"
  fi
}

resolve_tag() {
  if [ "$ZEROSIDE_VERSION" = "latest" ]; then
    if has_cmd curl; then
      effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${ZEROSIDE_REPO}/releases/latest" 2>/dev/null || true)"
      case "$effective_url" in
        */releases/tag/*)
          printf '%s' "${effective_url##*/}"
          return 0
          ;;
      esac
    fi

    api_json="$(fetch_stdout "https://api.github.com/repos/${ZEROSIDE_REPO}/releases/latest")"
    tag="$(printf '%s\n' "$api_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    [ -n "$tag" ] || err "failed to resolve latest release tag from ${ZEROSIDE_REPO}"
    printf '%s' "$tag"
  else
    case "$ZEROSIDE_VERSION" in
      v*) printf '%s' "$ZEROSIDE_VERSION" ;;
      *) printf 'v%s' "$ZEROSIDE_VERSION" ;;
    esac
  fi
}

compute_sha256() {
  file="$1"
  if has_cmd sha256sum; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif has_cmd shasum; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  else
    err "neither sha256sum nor shasum was found for checksum verification"
  fi
}

TARGET="$(detect_target)"
TAG="$(resolve_tag)"
ARCHIVE="zeroside-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${ZEROSIDE_REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t zeroside-install)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE}"
SUMS_PATH="${TMP_DIR}/SHA256SUMS.txt"
EXTRACT_DIR="${TMP_DIR}/extract"

log "Installing zeroside ${TAG} (${TARGET}) from ${ZEROSIDE_REPO}..."
fetch_to_file "${BASE_URL}/${ARCHIVE}" "$ARCHIVE_PATH"
fetch_to_file "${BASE_URL}/SHA256SUMS.txt" "$SUMS_PATH"

EXPECTED_SHA="$(awk -v target="$ARCHIVE" '$2 == target || $2 == ("./" target) || $2 == ("*" target) { print tolower($1); exit }' "$SUMS_PATH")"
[ -n "$EXPECTED_SHA" ] || err "checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt"

ACTUAL_SHA="$(compute_sha256 "$ARCHIVE_PATH")"
[ "$EXPECTED_SHA" = "$ACTUAL_SHA" ] || err "SHA256 mismatch for ${ARCHIVE}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}"
log "Verified SHA256 checksum (${ACTUAL_SHA})."

mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

BIN_SRC="${EXTRACT_DIR}/zeroside"
[ -f "$BIN_SRC" ] || err "extracted archive did not contain zeroside binary at root"

mkdir -p "$ZEROSIDE_INSTALL_DIR"
TMP_BIN="${ZEROSIDE_INSTALL_DIR}/.zeroside.tmp.$$"
cp "$BIN_SRC" "$TMP_BIN"
chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" "${ZEROSIDE_INSTALL_DIR}/zeroside"

log "Installed zeroside to ${ZEROSIDE_INSTALL_DIR}/zeroside"

case ":${PATH:-}:" in
  *":${ZEROSIDE_INSTALL_DIR}:"*) ;;
  *)
    log "Note: ${ZEROSIDE_INSTALL_DIR} is not on your PATH. Add it with:"
    log "  export PATH=\"${ZEROSIDE_INSTALL_DIR}:\$PATH\""
    ;;
esac
