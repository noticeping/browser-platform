#!/usr/bin/env bash
set -euo pipefail

SELKIES_VERSION="2.2.1"
DISPLAY_MODE="xvnc"
INSTALL_BIN_DIR="/opt/bp-v3/bin"
INSTALL_BIN_DIR_EXPLICIT=0
USER_MODE=0
USER_PREFIX=""
PREFIX_EXPLICIT=0
SKIP_APT=0

usage() {
  cat <<'EOF'
Usage: scripts/install-node.sh [--user [--prefix DIR]] [--display xvnc|selkies|both] [--bin-dir DIR] [--skip-apt]

Installs native host display & browser runtime dependencies for bp-node (Debian 12/13 or Ubuntu 24.04).
- --user             Install a zero-root user sysroot (Debian/Ubuntu with apt-get and dpkg-deb)
- --prefix DIR       User sysroot root (default ${BP_ROOT:-$HOME/.local/share/bp-node})
- --display xvnc     Lightweight TigerVNC/Xvnc + noVNC + Openbox (default)
- --display selkies  Genuine upstream Selkies 2.2.1 + Xvfb + Openbox + PulseAudio
- --display both     Install both xvnc and selkies
- --bin-dir DIR      bp-node binary directory (default /opt/bp-v3/bin, or PREFIX/bin with --user)
- --skip-apt         Skip apt package installation (user mode still regenerates launchers and env files)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --user)
      USER_MODE=1
      shift
      ;;
    --prefix)
      USER_PREFIX="${2:-}"
      PREFIX_EXPLICIT=1
      shift 2
      ;;
    --display)
      DISPLAY_MODE="${2:-}"
      shift 2
      ;;
    --bin-dir)
      INSTALL_BIN_DIR="${2:-}"
      INSTALL_BIN_DIR_EXPLICIT=1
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

if [ "$PREFIX_EXPLICIT" -eq 1 ] && [ "$USER_MODE" -eq 0 ]; then
  echo "--prefix requires --user." >&2
  exit 2
fi

if [ "$USER_MODE" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (or via sudo), or pass --user for zero-root sysroot install." >&2
  exit 1
fi

if [ "$USER_MODE" -eq 1 ]; then
  if ! command -v apt-get >/dev/null 2>&1 || ! command -v dpkg-deb >/dev/null 2>&1 \
    || ! command -v dpkg >/dev/null 2>&1 || [ ! -r /var/lib/dpkg/status ]; then
    echo "--user requires apt-get, dpkg-deb, dpkg, and readable /var/lib/dpkg/status. On a bare non-Debian/Ubuntu host, use the AIO single-container deployment." >&2
    exit 1
  fi
  if [ ! -r /etc/os-release ]; then
    echo "--user supports Debian/Ubuntu only. On a bare non-Debian/Ubuntu host, use the AIO single-container deployment." >&2
    exit 1
  fi
  if [ -z "$USER_PREFIX" ]; then
    USER_PREFIX="${BP_ROOT:-${HOME}/.local/share/bp-node}"
  fi
  if [ "$INSTALL_BIN_DIR_EXPLICIT" -eq 0 ]; then
    INSTALL_BIN_DIR="${USER_PREFIX}/bin"
  fi
fi

ARCH=$(dpkg --print-architecture)
case "$ARCH" in
  amd64) ARCH_TRIPLET="x86_64-linux-gnu" ;;
  arm64) ARCH_TRIPLET="aarch64-linux-gnu" ;;
  *)
    echo "Unsupported Debian/Ubuntu architecture: $ARCH" >&2
    exit 1
    ;;
esac

# shellcheck disable=SC1091
. /etc/os-release
if [ "$USER_MODE" -eq 1 ] && [ "${ID:-}" != debian ] && [ "${ID:-}" != ubuntu ]; then
  echo "--user supports Debian/Ubuntu only. On a bare non-Debian/Ubuntu host, use the AIO single-container deployment." >&2
  exit 1
fi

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

APT_OPTS=()
APT_TMP=""
SYSROOT=""
if [ "$USER_MODE" -eq 1 ]; then
  mkdir -p "$USER_PREFIX"
  USER_PREFIX=$(cd "$USER_PREFIX" && pwd)
  mkdir -p "$INSTALL_BIN_DIR"
  INSTALL_BIN_DIR=$(cd "$INSTALL_BIN_DIR" && pwd)
  SYSROOT="${USER_PREFIX}/sysroot"
  mkdir -p \
    "${USER_PREFIX}/bin" \
    "${USER_PREFIX}/data" \
    "${USER_PREFIX}/logs" \
    "${USER_PREFIX}/tmp" \
    "$SYSROOT" \
    "${USER_PREFIX}/wrappers"

  if [ "$SKIP_APT" -eq 0 ]; then
    APT_TMP=$(mktemp -d "${USER_PREFIX}/tmp/bp-apt.XXXXXX")
    trap 'rm -rf -- "$APT_TMP"' EXIT
    mkdir -p \
      "${APT_TMP}/lists/partial" \
      "${APT_TMP}/archives/partial" \
      "${APT_TMP}/empty-conf.d" \
      "${APT_TMP}/log"
    APT_OPTS=(
      -o "Dir::State::lists=${APT_TMP}/lists"
      -o "Dir::Cache::archives=${APT_TMP}/archives"
      -o "Dir::State::status=/var/lib/dpkg/status"
      -o "Dir::Etc::parts=${APT_TMP}/empty-conf.d"
      -o "Dir::Log=${APT_TMP}/log"
      -o "Debug::NoLocking=1"
      -o "APT::Sandbox::User=$(id -un)"
    )
  fi
fi

resolve_pkg() {
  local pkg="$1"
  if apt-cache "${APT_OPTS[@]}" show "${pkg}t64" >/dev/null 2>&1; then
    printf '%s\n' "${pkg}t64"
    return
  fi
  printf '%s\n' "$pkg"
}

resolve_t64_packages() {
  local index
  for index in "${!BASE_PKGS[@]}"; do
    case "${BASE_PKGS[$index]}" in
      libasound2|libatk-bridge2.0-0|libatk1.0-0|libcups2|libgtk-3-0)
        BASE_PKGS[$index]=$(resolve_pkg "${BASE_PKGS[$index]}")
        ;;
    esac
  done
}

if [ "$USER_MODE" -eq 1 ]; then
  if [ "$SKIP_APT" -eq 0 ]; then
    apt-get "${APT_OPTS[@]}" update -qq
    resolve_t64_packages

    PKGS=("${BASE_PKGS[@]}" tzdata proot)
    if [ "$DISPLAY_MODE" = "xvnc" ] || [ "$DISPLAY_MODE" = "both" ]; then
      PKGS+=("${XVNC_PKGS[@]}")
    fi
    if [ "$DISPLAY_MODE" = "selkies" ] || [ "$DISPLAY_MODE" = "both" ]; then
      PKGS+=("${SELKIES_PKGS[@]}")
    fi
    apt-get "${APT_OPTS[@]}" install -y --download-only --no-install-recommends "${PKGS[@]}"

    for DEB_PATH in "${APT_TMP}/archives/"*.deb; do
      [ -f "$DEB_PATH" ] || continue
      case "$(basename "$DEB_PATH")" in
        libc6_*|libc-bin_*) continue ;;
      esac
      dpkg-deb -x "$DEB_PATH" "$SYSROOT"
    done

    if [ -d "${SYSROOT}/usr/share/ca-certificates/mozilla" ]; then
      mkdir -p "${SYSROOT}/etc/ssl/certs"
      cat "${SYSROOT}/usr/share/ca-certificates/mozilla/"*.crt > "${SYSROOT}/etc/ssl/certs/ca-certificates.crt"
    fi

    if [ "$DISPLAY_MODE" = "selkies" ] || [ "$DISPLAY_MODE" = "both" ]; then
      DEB_NAME="selkies-${SELKIES_VERSION}-${OS_FLAVOR}-${ARCH}.deb"
      EXPECTED_SHA=$(selkies_sha256 "$OS_FLAVOR" "$ARCH")
      DEB_PATH="${APT_TMP}/${DEB_NAME}"
      PATH="${SYSROOT}/usr/bin:${PATH}" \
        LD_LIBRARY_PATH="${SYSROOT}/usr/lib/${ARCH_TRIPLET}:${SYSROOT}/lib/${ARCH_TRIPLET}:${SYSROOT}/usr/lib:${SYSROOT}/lib" \
        SSL_CERT_FILE="${SYSROOT}/etc/ssl/certs/ca-certificates.crt" \
        curl -fsSL -o "$DEB_PATH" "https://github.com/selkies-project/selkies/releases/download/${SELKIES_VERSION}/${DEB_NAME}"
      echo "${EXPECTED_SHA}  ${DEB_PATH}" | sha256sum -c -
      dpkg-deb -x "$DEB_PATH" "$SYSROOT"
    fi

    rm -rf "${SYSROOT}/usr/share/doc" "${SYSROOT}/usr/share/man" "${SYSROOT}/usr/share/info"
  fi

  if ! LD_LIBRARY_PATH="${SYSROOT}/usr/lib/${ARCH_TRIPLET}:${SYSROOT}/lib/${ARCH_TRIPLET}:${SYSROOT}/usr/lib:${SYSROOT}/lib" \
    "${SYSROOT}/usr/bin/proot" -b /bin/true:/bp-proot-check /bin/true; then
    echo "proot cannot run. The current kernel or container may disable ptrace; use the AIO single-container deployment or the root-mode installer." >&2
    exit 1
  fi

  PULSE_MOD_DIR=""
  if [ -d "${SYSROOT}/usr/lib" ]; then
    PULSE_MOD_DIR=$(find "${SYSROOT}/usr/lib" -maxdepth 3 -type d -name modules -path '*pulse*' | head -n 1 || true)
  fi
  SELKIES_SITE=""
  if [ -d "${SYSROOT}/opt/selkies/lib" ]; then
    SELKIES_SITE=$(find "${SYSROOT}/opt/selkies/lib" -maxdepth 2 -type d -name site-packages | head -n 1 || true)
  fi

  write_display_wrapper() {
    local wrapper_path="$1"
    local display_binary="$2"
    {
      printf '#!/usr/bin/env bash\nSYSROOT=%q\nDISPLAY_BINARY=%q\n' "$SYSROOT" "$display_binary"
      cat <<'WRAP'
cleanup() {
  if [ -r "/proc/$PID/task/$PID/children" ]; then
    read -r -a CHILD_PIDS < "/proc/$PID/task/$PID/children"
    for CHILD_PID in "${CHILD_PIDS[@]}"; do
      kill -TERM "$CHILD_PID" 2>/dev/null || true
    done
  fi
  kill -TERM "$PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true
}

"$SYSROOT/usr/bin/proot" \
  -b "$SYSROOT/usr/bin/xkbcomp:/usr/bin/xkbcomp" \
  -b "$SYSROOT/usr/share/X11/xkb:/usr/share/X11/xkb" \
  "$SYSROOT/usr/bin/$DISPLAY_BINARY" "$@" &
PID=$!
trap cleanup TERM INT
wait "$PID"
WRAP
    } > "$wrapper_path"
    chmod 755 "$wrapper_path"
  }

  if [ "$DISPLAY_MODE" = "xvnc" ] || [ "$DISPLAY_MODE" = "both" ]; then
    write_display_wrapper "${USER_PREFIX}/wrappers/Xvnc" "Xtigervnc"
  fi
  if [ "$DISPLAY_MODE" = "selkies" ] || [ "$DISPLAY_MODE" = "both" ]; then
    write_display_wrapper "${USER_PREFIX}/wrappers/Xvfb" "Xvfb"
    if [ -n "$PULSE_MOD_DIR" ]; then
      {
        printf '#!/usr/bin/env bash\nSYSROOT=%q\nPULSE_MOD_DIR=%q\n' "$SYSROOT" "$PULSE_MOD_DIR"
        cat <<'WRAP'
exec "$SYSROOT/usr/bin/pulseaudio" --dl-search-path="$PULSE_MOD_DIR" "$@"
WRAP
      } > "${USER_PREFIX}/wrappers/pulseaudio"
      chmod 755 "${USER_PREFIX}/wrappers/pulseaudio"
    fi
    {
      printf '#!/usr/bin/env bash\nSYSROOT=%q\nSELKIES_SITE=%q\n' "$SYSROOT" "$SELKIES_SITE"
      cat <<'WRAP'
export PYTHONHOME="$SYSROOT/usr"
export PYTHONPATH="${SELKIES_SITE}:$SYSROOT/usr/lib/python3/dist-packages"
exec "$SYSROOT/usr/bin/python3" -c 'import sys; from selkies.__main__ import main; sys.exit(main())' "$@"
WRAP
    } > "${USER_PREFIX}/wrappers/selkies"
    chmod 755 "${USER_PREFIX}/wrappers/selkies"
  fi

  {
    printf 'export BP_SYSROOT=%q\n' "$SYSROOT"
    printf 'export TMPDIR=%q\n' "${USER_PREFIX}/tmp"
    printf 'PULSE_MOD_DIR=%q\n' "$PULSE_MOD_DIR"
    printf 'export BP_ARCH_TRIPLET=%q\n' "$ARCH_TRIPLET"
    printf 'export BP_USER_PREFIX=%q\n' "$USER_PREFIX"
    printf 'export BP_INSTALL_BIN_DIR=%q\n' "$INSTALL_BIN_DIR"
    cat <<'ENV'
export PATH="${BP_USER_PREFIX}/wrappers:${BP_INSTALL_BIN_DIR}:${BP_SYSROOT}/usr/bin:${BP_SYSROOT}/bin:${PATH:-}"
BP_SYSROOT_LIBS="${BP_SYSROOT}/usr/lib/${BP_ARCH_TRIPLET}:${BP_SYSROOT}/lib/${BP_ARCH_TRIPLET}:${BP_SYSROOT}/usr/lib:${BP_SYSROOT}/usr/lib/${BP_ARCH_TRIPLET}/pulseaudio"
if [ -n "$PULSE_MOD_DIR" ]; then
  BP_SYSROOT_LIBS="${BP_SYSROOT_LIBS}:${PULSE_MOD_DIR}"
fi
export LD_LIBRARY_PATH="${BP_SYSROOT_LIBS}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export XDG_DATA_DIRS="${BP_SYSROOT}/usr/share:${XDG_DATA_DIRS:-/usr/local/share:/usr/share}"
export FONTCONFIG_PATH="${BP_SYSROOT}/etc/fonts"
export LIBGL_DRIVERS_PATH="${BP_SYSROOT}/usr/lib/${BP_ARCH_TRIPLET}/dri"
export IMLIB2_LOADER_PATH="${BP_SYSROOT}/usr/lib/${BP_ARCH_TRIPLET}/imlib2/loaders"
if [ -d "${BP_SYSROOT}/usr/share/zoneinfo" ]; then
  export ZONEINFO="${BP_SYSROOT}/usr/share/zoneinfo"
fi
if [ -s "${BP_SYSROOT}/etc/ssl/certs/ca-certificates.crt" ]; then
  export SSL_CERT_FILE="${BP_SYSROOT}/etc/ssl/certs/ca-certificates.crt"
fi
export BP_WAIT_DISPLAY_SOCKET=1
ENV
    if [ "$DISPLAY_MODE" = "xvnc" ] || [ "$DISPLAY_MODE" = "both" ]; then
      printf 'export BP_XVNC_LAUNCHER=%q\n' "${INSTALL_BIN_DIR}/bp-display"
      printf 'export BP_NOVNC_DIR=%q\n' "${SYSROOT}/usr/share/novnc"
    fi
    if [ "$DISPLAY_MODE" = "selkies" ] || [ "$DISPLAY_MODE" = "both" ]; then
      printf 'export BP_SELKIES_LAUNCHER=%q\n' "${INSTALL_BIN_DIR}/bp-selkies"
      printf 'export BP_SELKIES_BIN=%q\n' "${USER_PREFIX}/wrappers/selkies"
    fi
  } > "${USER_PREFIX}/env.sh"
  chmod 644 "${USER_PREFIX}/env.sh"

  {
    printf '#!/usr/bin/env bash\nset -euo pipefail\nsource %q\nexec %q "$@"\n' \
      "${USER_PREFIX}/env.sh" "${INSTALL_BIN_DIR}/bp-node"
  } > "${INSTALL_BIN_DIR}/bp-node-user"
  chmod 755 "${INSTALL_BIN_DIR}/bp-node-user"

  echo ""
  echo "User-mode bp-node sysroot installed (--display ${DISPLAY_MODE})."
  echo "Start: ${INSTALL_BIN_DIR}/bp-node-user serve --dir ${USER_PREFIX}/data --backend native"
  echo "Enroll: ${INSTALL_BIN_DIR}/bp-node-user enroll --dir ${USER_PREFIX}/data --name <name> --center <https-url> --mtls-url <mtls-url> --token <token>"
  echo "For systemd --user, set ExecStart=${INSTALL_BIN_DIR}/bp-node-user serve --dir ${USER_PREFIX}/data --backend native in ~/.config/systemd/user/bp-node.service, then run systemctl --user daemon-reload && systemctl --user enable --now bp-node."
  echo "To keep the user service running after logout, enable linger with loginctl enable-linger \"\$USER\" (administrator access may be needed)."
  exit 0
fi

if [ "$SKIP_APT" -eq 0 ]; then
  apt-get update
  resolve_t64_packages
  PKGS=("${BASE_PKGS[@]}")
  if [ "$DISPLAY_MODE" = "xvnc" ] || [ "$DISPLAY_MODE" = "both" ]; then
    PKGS+=("${XVNC_PKGS[@]}")
  fi
  if [ "$DISPLAY_MODE" = "selkies" ] || [ "$DISPLAY_MODE" = "both" ]; then
    PKGS+=("${SELKIES_PKGS[@]}")
  fi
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
