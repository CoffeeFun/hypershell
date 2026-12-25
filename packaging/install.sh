#!/bin/sh
# Hypershell installer for Linux and macOS. Windows users: packaging/install.ps1.
#
# One-line install (see the repository README for the documented paths):
#   curl -fsSL https://raw.gitcode.com/openeuler/hypershell/raw/master/packaging/install.sh | bash
#
# Options (when run from a downloaded copy):
#   --version TAG   release tag to install (default: latest release)
#   --venv DIR      virtualenv for the Python SDK (default: ./.venv)
#   --skip-sdk      install only the native runtime, no Python SDK
#   --sdk-only      install only the Python SDK wheel, no system package
#   --apparmor      also install the opt-in Ubuntu AppArmor companion (deb hosts)
#   --cli           macOS: also install the standalone CLI into /usr/local/bin
#
# The installer verifies every downloaded file against the release's
# SHA256SUMS before running any package manager.

set -eu

REPO="openeuler/hypershell"
API_URL="https://api.gitcode.com/api/v5/repos/${REPO}/releases"
# HYPERSHELL_DOWNLOAD_BASE overrides the package download root (CI serves
# freshly built artifacts in the release layout from a local HTTP server).
DOWNLOAD_BASE="${HYPERSHELL_DOWNLOAD_BASE:-https://gitcode.com/${REPO}/releases/download}"
RAW_BASE="https://raw.gitcode.com/${REPO}/raw/master"

VERSION=""
VENV=""
SKIP_SDK=0
SDK_ONLY=0
APPARMOR=0
MAC_CLI=0

usage() {
    sed -n '2,17p' "$0" 2>/dev/null || echo "see the script header for options"
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION="${2:?}"; shift 2 ;;
        --venv) VENV="${2:?}"; shift 2 ;;
        --skip-sdk) SKIP_SDK=1; shift ;;
        --sdk-only) SDK_ONLY=1; shift ;;
        --apparmor) APPARMOR=1; shift ;;
        --cli) MAC_CLI=1; shift ;;
        -h|--help) usage ;;
        *) echo "install.sh: unknown option: $1" >&2; usage ;;
    esac
done

fail() {
    echo "install.sh: $*" >&2
    exit 1
}

note() {
    echo "install.sh: $*"
}

command -v curl >/dev/null 2>&1 || fail "curl is required"
if command -v sha256sum >/dev/null 2>&1; then
    SHA="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
    SHA="shasum -a 256"
else
    fail "sha256sum or shasum is required to verify downloads"
fi

hash_of() {
    $SHA "$1" | awk '{print $1}'
}

# --- resolve the release tag -------------------------------------------------

latest_release() {
    # Prefer the newest non-prerelease release; python3 parses the JSON
    # properly, the grep fallback just takes the first listed tag.
    if command -v python3 >/dev/null 2>&1; then
        curl -fsSL --retry 3 "$API_URL" | python3 -c '
import json, sys
try:
    releases = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
if releases:
    chosen = next((r for r in releases if not r.get("prerelease")), releases[0])
    if chosen.get("prerelease"):
        print("PRE:" + chosen["tag_name"])
    else:
        print(chosen["tag_name"])
' 2>/dev/null && return 0
    fi
    curl -fsSL --retry 3 "$API_URL" \
        | grep -o '"tag_name": *"[^"]*"' | head -n 1 \
        | sed 's/.*: *"//;s/"$//'
}

if [ -z "$VERSION" ]; then
    RESOLVED=$(latest_release) || true
    case "$RESOLVED" in
        PRE:*) VERSION=${RESOLVED#PRE:}
               note "WARNING: only pre-release versions exist; installing $VERSION" ;;
        *) VERSION=$RESOLVED ;;
    esac
    [ -n "$VERSION" ] || fail "cannot resolve the latest release from $API_URL"
fi
VER_NUM=${VERSION#v}
note "installing release $VERSION"

# --- detect the platform ------------------------------------------------------

SYSTEM=$(uname -s)
MACHINE=$(uname -m)
case "$SYSTEM:$MACHINE" in
    Linux:x86_64|Linux:amd64) OS=linux; ARCH=x86_64 ;;
    Linux:aarch64|Linux:arm64) OS=linux; ARCH=aarch64 ;;
    Darwin:arm64) OS=macos; ARCH=arm64 ;;
    *)
        fail "unsupported platform $SYSTEM $MACHINE.
Linux needs x86_64 or aarch64, macOS needs arm64;
on Windows use packaging/install.ps1 from $RAW_BASE/packaging/install.ps1" ;;
esac

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

download() {
    note "downloading $(basename "$1")"
    curl -fsSL --retry 3 -o "$1" "$2" \
        || fail "download failed: $2"
}

verify_file() {
    # verify_file <file> <SHA256SUMS file>
    want=$(grep -E "(^|/)$(basename "$1")\$" "$2" | awk '{print $1}' | head -n 1)
    [ -n "$want" ] || fail "no checksum recorded for $(basename "$1") in $2"
    got=$(hash_of "$1")
    [ "$got" = "$want" ] || fail "checksum mismatch for $(basename "$1"):
  expected $want
  got      $got"
}

# --- gather and verify the files for this platform ---------------------------

if [ "$OS" = "linux" ]; then
    if [ "$SDK_ONLY" -eq 0 ]; then
        if command -v apt-get >/dev/null 2>&1; then
            PKG=deb
        elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1 \
            || command -v zypper >/dev/null 2>&1; then
            PKG=rpm
        else
            fail "no supported package manager found (apt-get, dnf, yum or zypper)"
        fi
    fi
    SUMS_FILE="$WORK/SHA256SUMS.linux"
    download "$SUMS_FILE" "$DOWNLOAD_BASE/$VERSION/SHA256SUMS.linux"
    WHEEL="$WORK/hypershell_runtime-${VER_NUM}-py3-none-any.whl"
    download "$WHEEL" "$DOWNLOAD_BASE/$VERSION/$(basename "$WHEEL")"
    verify_file "$WHEEL" "$SUMS_FILE"
    if [ "$OS" = "linux" ] && [ "${PKG:-}" = "deb" ]; then
        DEB_ARCH=amd64; [ "$ARCH" = "aarch64" ] && DEB_ARCH=arm64
        NATIVE_PKG="$WORK/hypershell_${VER_NUM}-1_${DEB_ARCH}.deb"
        download "$NATIVE_PKG" "$DOWNLOAD_BASE/$VERSION/$(basename "$NATIVE_PKG")"
        verify_file "$NATIVE_PKG" "$SUMS_FILE"
        if [ "$APPARMOR" -eq 1 ]; then
            APPARMOR_PKG="$WORK/hypershell-apparmor_${VER_NUM}-1_all.deb"
            download "$APPARMOR_PKG" "$DOWNLOAD_BASE/$VERSION/$(basename "$APPARMOR_PKG")"
            verify_file "$APPARMOR_PKG" "$SUMS_FILE"
        fi
    elif [ "$OS" = "linux" ] && [ "${PKG:-}" = "rpm" ]; then
        NATIVE_PKG="$WORK/hypershell-${VER_NUM}-1.${ARCH}.rpm"
        download "$NATIVE_PKG" "$DOWNLOAD_BASE/$VERSION/$(basename "$NATIVE_PKG")"
        verify_file "$NATIVE_PKG" "$SUMS_FILE"
    fi
else
    SUMS_FILE="$WORK/SHA256SUMS.macos"
    download "$SUMS_FILE" "$DOWNLOAD_BASE/$VERSION/SHA256SUMS.macos"
    WHEEL="$WORK/hypershell_runtime-${VER_NUM}-py3-none-macosx_26_0_arm64.whl"
    download "$WHEEL" "$DOWNLOAD_BASE/$VERSION/$(basename "$WHEEL")"
    verify_file "$WHEEL" "$SUMS_FILE"
    if [ "$MAC_CLI" -eq 1 ]; then
        CLI_TAR="$WORK/hypershell-${VER_NUM}-macos-arm64.tar.gz"
        download "$CLI_TAR" "$DOWNLOAD_BASE/$VERSION/$(basename "$CLI_TAR")"
        verify_file "$CLI_TAR" "$SUMS_FILE"
    fi
fi

SUDO=sudo
if [ "$(id -u)" -eq 0 ] || ! command -v sudo >/dev/null 2>&1; then
    SUDO=""
fi

# --- native runtime -----------------------------------------------------------

if [ "${PKG:-}" = "deb" ]; then
    note "installing DEB package (needs root)"
    $SUDO apt-get install -y "$NATIVE_PKG"
    if [ "$APPARMOR" -eq 1 ]; then
        note "installing the opt-in AppArmor companion"
        $SUDO apt-get install -y "$APPARMOR_PKG"
    fi
elif [ "${PKG:-}" = "rpm" ]; then
    note "installing RPM package (needs root)"
    if command -v dnf >/dev/null 2>&1; then
        $SUDO dnf install -y "$NATIVE_PKG"
    elif command -v yum >/dev/null 2>&1; then
        $SUDO yum install -y "$NATIVE_PKG"
    else
        $SUDO zypper install -y "$NATIVE_PKG"
    fi
fi

if [ "$OS" = "macos" ] && [ "$MAC_CLI" -eq 1 ]; then
    note "installing the CLI into /usr/local/bin (needs root)"
    tar -xzf "$CLI_TAR" -C "$WORK"
    $SUDO install -m 0755 "$WORK/hypershell-${VER_NUM}-macos-arm64/hypershell" \
        /usr/local/bin/hypershell
fi

# --- Python SDK ---------------------------------------------------------------

if [ "$SKIP_SDK" -eq 1 ]; then
    note "SDK install skipped (--skip-sdk)"
else
    command -v python3 >/dev/null 2>&1 \
        || fail "python3 is required for the SDK (>= 3.11)"
    python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
        || fail "the SDK needs Python 3.11 or newer (found $(python3 -V 2>&1))"
    VENV=${VENV:-./.venv}
    if [ ! -x "$VENV/bin/python" ]; then
        note "creating virtualenv $VENV"
        python3 -m venv "$VENV" \
            || fail "virtualenv creation failed; on Debian/Ubuntu install python3-venv"
    fi
    note "installing the SDK wheel into $VENV"
    "$VENV/bin/python" -m pip install --quiet --upgrade "$WHEEL"
    "$VENV/bin/python" -c 'import hypershell; print("SDK", hypershell.__version__, "ready")' \
        || fail "SDK import verification failed"
fi

# --- final verification and next steps ----------------------------------------

echo
cli=
if [ -n "${PKG:-}" ]; then
    cli=/usr/bin/hypershell
elif [ "$OS" = macos ] && [ "$MAC_CLI" -eq 1 ]; then
    cli=/usr/local/bin/hypershell
fi
if [ -n "$cli" ]; then
    "$cli" --version
    mkdir "$WORK/verify"
    profile=python-code
    if [ "$OS" = macos ]; then
        # Match the documented one-shot example without changing user profiles.
        profile="$WORK/verify.toml"
        "$cli" profile show macos-tool-execution > "$WORK/template.toml"
        awk '{print} /^\[execution\]$/ {print "allow_child_processes = false"}' "$WORK/template.toml" > "$profile"
    fi
    if result=$("$cli" run --profile "$profile" --workspace "$WORK/verify" -- /bin/sh -c 'echo hypershell-ok') && [ "$result" = hypershell-ok ]; then
        note "sandbox execution verified"
    else
        echo "install.sh: warning: CLI installed but sandbox execution failed. Run hypershell check --probe-only for host diagnostics." >&2
    fi
fi
echo "install.sh: done."
if [ "$SKIP_SDK" -eq 0 ]; then
    echo "  Python SDK:      source $VENV/bin/activate"
fi
if [ -n "$cli" ] && [ "$OS" = linux ]; then
    echo "  CLI quick start: hypershell run --profile python-code -- /bin/sh -c 'echo ok'"
fi
echo "  Documentation:   https://gitcode.com/openeuler/hypershell (docs/)"
