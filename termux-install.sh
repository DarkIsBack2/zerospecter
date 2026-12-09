#!/data/data/com.termux/files/usr/bin/bash
# ZeroSpecter installer for Termux (Android).
#
#   bash termux-install.sh
#
# Installs Python and build tools, prefers prebuilt Android wheels, compiles only
# what has no wheel, then installs this project and prints the version.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1

say()  { printf '\033[38;5;99m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[38;5;214m  !\033[0m %s\n' "$*"; }
die()  { printf '\033[38;5;203merror:\033[0m %s\n' "$*" >&2; exit 1; }

command -v pkg >/dev/null 2>&1 || die "this script is for Termux (pkg not found)"
[ -n "${PREFIX:-}" ] || die "PREFIX is not set; run it inside Termux, not via su"

export PIP_USER=0
export PIP_DISABLE_PIP_VERSION_CHECK=1
TUR="https://termux-user-repository.github.io/pypi/"

say "installing Python and build tools"
pkg update -y || warn "pkg update failed; continuing with what is installed"
pkg install -y python clang rust binutils pkg-config libffi openssl libyaml \
  || die "could not install the build toolchain"

PY="$(command -v python || command -v python3)" || die "no python after install"
say "python: $($PY -V 2>&1)"

say "updating pip"
$PY -m pip install --upgrade pip setuptools wheel >/dev/null || warn "pip upgrade failed"

# 1. Prebuilt Android wheels first: pydantic-core and aiohttp have no manylinux
#    equivalent on bionic, and building them is the usual failure point.
say "trying prebuilt Android wheels (Termux User Repository)"
$PY -m pip install --extra-index-url "$TUR" pydantic aiohttp \
  || warn "prebuilt index did not cover everything; will compile the rest"

# 2. Known clang 18 problem: -fno-openmp-implicit-rpath leaks from the sysconfig
#    into extension builds and clang rejects it. Strip it before compiling.
if ! $PY -c "import aiohttp" >/dev/null 2>&1; then
  say "aiohttp still missing; patching the Python sysconfig before compiling"
  for f in "$PREFIX"/lib/python3.*/_sysconfigdata*.py; do
    [ -f "$f" ] || continue
    sed -i 's/-fno-openmp-implicit-rpath//g' "$f" && say "patched $(basename "$f")"
  done
  $PY -m pip install aiohttp || die "aiohttp could not be built; install it with: pkg install python-aiohttp"
fi

if ! $PY -c "import pydantic" >/dev/null 2>&1; then
  say "pydantic still missing; building pydantic-core with rust"
  $PY -m pip install --no-binary pydantic-core --extra-index-url "$TUR" pydantic \
    || die "pydantic could not be built; install rust with: pkg install rust"
fi

# 3. The project itself, no build isolation so it reuses the wheels just installed.
say "installing ZeroSpecter"
$PY -m pip install --no-build-isolation . || die "project install failed"

say "done"
$PY -m zerospecter --version || warn "installed, but the CLI did not answer --version"
cat <<'EOF'

Next:
  zerospecter <target> -m vuln --yes --i-have-authorization
  bash start <target> -m vuln --yes --i-have-authorization

Browser features need Chromium under termux-x11; see TERMUX.md.
EOF
