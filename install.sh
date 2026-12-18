#!/bin/sh
set -eu

SYMBIOTE_REPO="${SYMBIOTE_REPO:-https://github.com/wal8y/symbiote}"
SYMBIOTE_REF="${SYMBIOTE_REF:-main}"
SYMBIOTE_VERSION="${SYMBIOTE_VERSION:-latest}"
SYMBIOTE_HOME="${SYMBIOTE_HOME:-$HOME/.symbiote}"
SYMBIOTE_BIN_DIR="${SYMBIOTE_BIN_DIR:-$HOME/.local/bin}"
APP="$SYMBIOTE_HOME/app"
TMP_DIR=""

esc() { printf '\033[%sm' "$1"; }

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  case "${COLORTERM:-}" in
    truecolor|24bit) C_LIT="$(esc '1;38;2;168;85;247')"; C_TXT="$(esc '38;2;192;132;252')"; C_DIM="$(esc '38;2;91;33;182')"; C_ERR="$(esc '1;38;2;251;113;133')" ;;
    *) C_LIT="$(esc '1;38;5;135')"; C_TXT="$(esc '38;5;177')"; C_DIM="$(esc '38;5;55')"; C_ERR="$(esc '1;38;5;204')" ;;
  esac
  C_OFF="$(esc 0)"
else
  C_LIT=''; C_TXT=''; C_DIM=''; C_ERR=''; C_OFF=''
fi

say() { printf '%ssymbiote%s %s%s%s\n' "$C_LIT" "$C_OFF" "$C_TXT" "$*" "$C_OFF"; }
note() { printf '         %s%s%s\n' "$C_DIM" "$*" "$C_OFF"; }
die() { printf '%ssymbiote: %s%s\n' "$C_ERR" "$*" "$C_OFF" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi
}

banner() {
  printf '\n%s  S Y M B I O T E%s\n%s  living in the host%s\n\n' "$C_LIT" "$C_OFF" "$C_DIM" "$C_OFF"
}

require_https() {
  case "$1" in
    https://*) ;;
    *) die "$2 must be an https:// URL (got $1)" ;;
  esac
}

safe_path() {
  case "$1" in
    *"'"*|*'"'*|*\\*|*'$'*|*'`'*) die "Paths with quotes, backslashes or \$ are not supported: $1" ;;
  esac
}

download() {
  if has curl; then
    curl --proto '=https' --tlsv1.2 -fsSL --retry 2 -o "$2" "$1"
  elif has wget; then
    wget --https-only -q -O "$2" "$1"
  else
    die "curl or wget is required"
  fi
}

sha256_of() {
  if has sha256sum; then
    sha256sum "$1" | cut -d ' ' -f 1
  elif has shasum; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  else
    die "sha256sum or shasum is required to verify the download"
  fi
}

check_prereqs() {
  has git || die "git is required. Install it with your package manager and run this again."
  has node || die "Node.js 20 or newer is required: https://nodejs.org/en/download"
  has npm || die "npm is required (it ships with Node.js)."
  node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 20 ? 0 : 1)' \
    || die "Node.js 20 or newer is required (found $(node --version))."
  NODE_BIN="$(command -v node)"
  require_https "$SYMBIOTE_REPO" SYMBIOTE_REPO
  safe_path "$SYMBIOTE_HOME"
  safe_path "$SYMBIOTE_BIN_DIR"
  safe_path "$NODE_BIN"
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    *) die "Unsupported system $os. On Windows use install.ps1." ;;
  esac
  case "$arch" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) die "Unsupported CPU $arch" ;;
  esac
  if [ "$os" = macos ] && [ "$arch" = x86_64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]; then
    arch=aarch64
  fi
  ASSET="symbiote-$os-$arch"
}

fetch_source() {
  mkdir -p "$SYMBIOTE_HOME"
  chmod 700 "$SYMBIOTE_HOME"
  if [ -d "$APP/.git" ]; then
    say "updating $APP"
    if [ -n "$(git -C "$APP" status --porcelain --untracked-files=no)" ]; then
      die "$APP has local changes. Move them away or set SYMBIOTE_HOME to another directory."
    fi
    git -C "$APP" fetch --quiet --depth 1 origin "$SYMBIOTE_REF"
    git -C "$APP" checkout --quiet --detach FETCH_HEAD
  else
    say "fetching Symbiote ($SYMBIOTE_REF) into $APP"
    git clone --quiet --depth 1 --branch "$SYMBIOTE_REF" "$SYMBIOTE_REPO.git" "$APP"
  fi
  say "installing console dependencies"
  (cd "$APP" && npm ci --omit=dev --no-audit --no-fund --loglevel=error)
}

release_base() {
  if [ "$SYMBIOTE_VERSION" = latest ]; then
    printf '%s/releases/latest/download' "$SYMBIOTE_REPO"
  else
    printf '%s/releases/download/%s' "$SYMBIOTE_REPO" "$SYMBIOTE_VERSION"
  fi
}

cargo_bin() {
  if has cargo; then command -v cargo; elif [ -x "$HOME/.cargo/bin/cargo" ]; then printf '%s' "$HOME/.cargo/bin/cargo"; fi
}

install_binary() {
  dest="$SYMBIOTE_HOME/bin/symbiote"
  mkdir -p "$SYMBIOTE_HOME/bin"
  TMP_DIR="$(mktemp -d)"
  base="$(release_base)"
  say "looking for a prebuilt core for $ASSET"
  if download "$base/$ASSET" "$TMP_DIR/$ASSET" 2>/dev/null; then
    if download "$base/$ASSET.sha256" "$TMP_DIR/$ASSET.sha256" 2>/dev/null; then
      expected="$(cut -d ' ' -f 1 < "$TMP_DIR/$ASSET.sha256" | tr -d '\r\n')"
      printf '%s' "$expected" | grep -Eq '^[0-9a-fA-F]{64}$' || die "The published checksum for $ASSET is malformed."
      actual="$(sha256_of "$TMP_DIR/$ASSET")"
      expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"
      [ "$expected" = "$actual" ] || die "Checksum mismatch for $ASSET (expected $expected, got $actual). Nothing was installed."
      say "checksum verified"
    else
      note "no .sha256 is published for this release; the download was not checksum-verified"
    fi
    mv "$TMP_DIR/$ASSET" "$dest"
    chmod 755 "$dest"
    return 0
  fi
  cargo="$(cargo_bin)"
  if [ -n "$cargo" ]; then
    say "no prebuilt core for $ASSET; building it with cargo (a few minutes)"
    "$cargo" build --release --locked -p symbioted --manifest-path "$APP/rust/Cargo.toml"
    cp "$APP/rust/target/release/symbiote" "$dest"
    chmod 755 "$dest"
    return 0
  fi
  die "There is no prebuilt Symbiote core for $ASSET yet and Rust is not installed.
Install Rust from https://rustup.rs (one command), then run this installer again.
It will build the core from source with: cargo build --release -p symbioted"
}

install_shim() {
  mkdir -p "$SYMBIOTE_BIN_DIR"
  shim="$SYMBIOTE_BIN_DIR/symbiote"
  printf '#!/bin/sh\nSYMBIOTE_HOME='"'"'%s'"'"' SYMBIOTE_BIN='"'"'%s'"'"' exec '"'"'%s'"'"' '"'"'%s'"'"' "$@"\n' \
    "$SYMBIOTE_HOME" "$SYMBIOTE_HOME/bin/symbiote" "$NODE_BIN" "$APP/bin/symbiote.js" > "$shim"
  chmod 755 "$shim"
  say "installed the symbiote command at $shim"
  case ":$PATH:" in
    *":$SYMBIOTE_BIN_DIR:"*) ;;
    *) note "add $SYMBIOTE_BIN_DIR to your PATH to run symbiote from anywhere" ;;
  esac
}

hand_off() {
  if [ "${SYMBIOTE_NO_SETUP:-0}" = 1 ]; then
    say "done. Run: symbiote setup"
    return 0
  fi
  if [ -t 1 ] && (exec </dev/tty) 2>/dev/null; then
    say "starting the setup wizard"
    if [ "${SYMBIOTE_WINDOW:-0}" = 1 ]; then
      set -- setup --window
    else
      set -- setup
    fi
    SYMBIOTE_BIN="$SYMBIOTE_HOME/bin/symbiote"
    export SYMBIOTE_HOME SYMBIOTE_BIN
    "$NODE_BIN" "$APP/bin/symbiote.js" "$@" </dev/tty
  else
    say "installed. No terminal is attached, so run the wizard yourself: symbiote setup"
  fi
}

main() {
  trap cleanup EXIT INT TERM
  banner
  check_prereqs
  detect_target
  fetch_source
  install_binary
  install_shim
  hand_off
}

main "$@"
