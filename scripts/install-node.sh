#!/usr/bin/env bash
set -euo pipefail

SELKIES_VERSION="2.2.1"
DISPLAY_MODE="xvnc"
INSTALL_BIN_DIR="/opt/bp-v3/bin"
SKIP_APT=0

usage() {
  cat <<'EOF'
Usage: scripts/install-node.sh [--display xvnc|selkies|both] [--bin-dir /opt/bp-v3/bin]

Installs native host display & browser runtime dependencies for bp-node (Debian 12/13 or Ubuntu 24.04).
- --display xvnc     Lightweight TigerVNC/Xvnc + noVNC + Openbox (default)
- --display selkies  Genuine upstream Selkies 2.2.1 (isolated /opt/selkies) + Xvfb + Openbox + PulseAudio
- --display both     Install both xvnc and selkies on a single host
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --display)
      DISPLAY_MODE="${2:-}"
      shift 2
      ;;
    --bin-dir)
      INSTALL_BIN_DIR="${2:-}"
      shift 2
      ;;
    --skip-apt)
      SKIP_APT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$DISPLAY_MODE" in
  xvnc|selkies|both) ;;
  *)
    echo "Invalid --display value: $DISPLAY_MODE (expected xvnc, selkies, or both)" >&2
    exit 2
    ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (or via sudo)." >&2
  exit 1
fi

ARCH=$(dpkg --print-architecture)
case "$ARCH" in
  amd64|arm64) ;;
  *)
    echo "Unsupported Debian/Ubuntu architecture: $ARCH" >&2
    exit 1
    ;;
esac

# shellcheck disable=SC1091
. /etc/os-release
OS_FLAVOR=""
case "${ID:-}:${VERSION_CODENAME:-}" in
  debian:bookworm) OS_FLAVOR="debianbookworm" ;;
  debian:trixie)   OS_FLAVOR="debiantrixie" ;;
  ubuntu:noble)    OS_FLAVOR="ubuntu24.04" ;;
  ubuntu:resolute) OS_FLAVOR="ubuntu26.04" ;;
  *)
    if [ "$DISPLAY_MODE" != "xvnc" ]; then
      echo "Unsupported OS for prebuilt Selkies .deb: ${ID:-unknown} ${VERSION_CODENAME:-unknown}" >&2
      exit 1
    fi
    ;;
esac

selkies_sha256() {
  case "${1}:${2}" in
    debianbookworm:amd64) echo "c4f3330e9774afd8975a812df4f701cd3cf5f58c7481dfbe12b4cbda49f3a753" ;;
    debianbookworm:arm64) echo "dfa4517d5eef9ae10105360af58ca7d1c65a72c09e704554542a6e13013ab7e5" ;;
    debiantrixie:amd64)   echo "c59c3e5a528778d80f9daa552faae9b0c0cfae853c3ebbb380d8e6a850eb43d" ;;
    debiantrixie:arm64)   echo "f5b422b470a05360e1f908b14f945c31f65c43e53bee43e4b0aceb887a334a0d" ;;
    ubuntu24.04:amd64)    echo "4bc87969acf45951fbf6148b9d7e23717df58411e5a47d361b99b78842caaa8c" ;;
    ubuntu24.04:arm64)    echo "dd9564100900cbbd2fe8cd7695c0a211a8c6abc32f2932c15dcfd631ac382dec" ;;
    ubuntu26.04:amd64)    echo "69e0f7412c6b8eb34d1b1df916a3f870219595ad47600343077d44d6e0430490" ;;
    ubuntu26.04:arm64)    echo "58597d56ea399208b29f6e1ca4f643654582488b11b507aefbb56dce1b481091" ;;
    *) return 1 ;;
  esac
}

BASE_PKGS=(
  ca-certificates curl fontconfig fonts-noto-cjk
  libasound2 libatk-bridge2.0-0 libatk1.0-0 libcups2 libdbus-1-3
  libdrm2 libgbm1 libgtk-3-0 libnspr4 libnss3 libpulse0
  libx11-xcb1 libxkbcommon0 libxtst6 openbox scrot
  x11-xserver-utils xclip xdotool xsettingsd
)
XVNC_PKGS=(tigervnc-standalone-server novnc)
SELKIES_PKGS=(
  xvfb pulseaudio procps python3 libegl1 libgl1-mesa-dri libpixman-1-0
  libva2 libva-drm2 libva-x11-2 libwayland-server0 libxcb-dri3-0
)

PKGS=("${BASE_PKGS[@]}")
if [ "$DISPLAY_MODE" = "xvnc" ] || [ "$DISPLAY_MODE" = "both" ]; then
  PKGS+=("${XVNC_PKGS[@]}")
fi
if [ "$DISPLAY_MODE" = "selkies" ] || [ "$DISPLAY_MODE" = "both" ]; then
  PKGS+=("${SELKIES_PKGS[@]}")
fi

if [ "$SKIP_APT" -eq 0 ]; then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${PKGS[@]}"
fi

if [ "$DISPLAY_MODE" = "selkies" ] || [ "$DISPLAY_MODE" = "both" ]; then
  DEB_NAME="selkies-${SELKIES_VERSION}-${OS_FLAVOR}-${ARCH}.deb"
  EXPECTED_SHA=$(selkies_sha256 "$OS_FLAVOR" "$ARCH")
  TMP_DIR=$(mktemp -d /tmp/bp-selkies-install.XXXXXX)
  trap 'rm -rf -- "$TMP_DIR"' EXIT
  curl -fsSL -o "${TMP_DIR}/${DEB_NAME}" "https://github.com/selkies-project/selkies/releases/download/${SELKIES_VERSION}/${DEB_NAME}"
  echo "${EXPECTED_SHA}  ${TMP_DIR}/${DEB_NAME}" | sha256sum -c -
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${TMP_DIR}/${DEB_NAME}"
fi

echo ""
echo "Native bp-node runtime dependencies installed (--display ${DISPLAY_MODE})."
echo "Recommended environment variables for bp-node.service:"
if [ "$DISPLAY_MODE" = "xvnc" ] || [ "$DISPLAY_MODE" = "both" ]; then
  echo "  BP_XVNC_LAUNCHER=${INSTALL_BIN_DIR}/bp-display"
  echo "  BP_NOVNC_DIR=/usr/share/novnc"
fi
if [ "$DISPLAY_MODE" = "selkies" ] || [ "$DISPLAY_MODE" = "both" ]; then
  echo "  BP_SELKIES_LAUNCHER=${INSTALL_BIN_DIR}/bp-selkies"
  echo "  BP_SELKIES_BIN=/opt/selkies/bin/selkies"
fi
echo "  BP_WAIT_DISPLAY_SOCKET=1"
echo "Optional built-in direct HTTPS: pass --tls-listen :28443 to bp-node serve and allow TCP 28443."
