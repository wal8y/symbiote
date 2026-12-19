#!/bin/sh
set -eu

SYMBIOTE_REPO="${SYMBIOTE_REPO:-https://github.com/wal8y/symbiote}"
SYMBIOTE_REF="${SYMBIOTE_REF:-main}"
SYMBIOTE_VERSION="${SYMBIOTE_VERSION:-latest}"
SYMBIOTE_BIN_DIR="${SYMBIOTE_BIN_DIR:-}"
FROM_SOURCE="${SYMBIOTE_FROM_SOURCE:-0}"
NO_SETUP="${SYMBIOTE_NO_SETUP:-0}"
ASSUME_YES=0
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

usage() {
  cat <<'EOF'
Install Symbiote, a single self-contained binary, then start `symbiote setup`.

  sh install.sh [--from-source] [--bin-dir DIR] [--system] [--version vX.Y.Z] [--no-setup] [--yes]

  --from-source   build with cargo from a git clone instead of downloading a release
  --bin-dir DIR   install the binary into DIR
  --system        install into /usr/local/bin (asks before using sudo)
  --version TAG   a release tag such as v2.0.0 (default: latest)
  --no-setup      install only; run `symbiote setup` yourself later
  --yes           do not ask; use ~/.local/bin unless --bin-dir or --system is given

Environment: SYMBIOTE_REPO, SYMBIOTE_REF (for --from-source), SYMBIOTE_VERSION,
SYMBIOTE_BIN_DIR, SYMBIOTE_NO_SETUP=1, SYMBIOTE_FROM_SOURCE=1.
EOF
}

cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi
}

banner() {
  printf '\n%s  S Y M B I O T E%s\n%s  living in the host%s\n\n' "$C_LIT" "$C_OFF" "$C_DIM" "$C_OFF"
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --from-source) FROM_SOURCE=1 ;;
      --bin-dir) [ $# -ge 2 ] || die "--bin-dir needs a directory"; SYMBIOTE_BIN_DIR="$2"; shift ;;
      --bin-dir=*) SYMBIOTE_BIN_DIR="${1#--bin-dir=}" ;;
      --system) SYMBIOTE_BIN_DIR=/usr/local/bin ;;
      --version) [ $# -ge 2 ] || die "--version needs a tag"; SYMBIOTE_VERSION="$2"; shift ;;
      --version=*) SYMBIOTE_VERSION="${1#--version=}" ;;
      --no-setup) NO_SETUP=1 ;;
      --yes|-y) ASSUME_YES=1 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option $1 (see --help)" ;;
    esac
    shift
  done
}

can_ask() {
  [ "$ASSUME_YES" = 0 ] && [ -t 1 ] && (exec </dev/tty) 2>/dev/null
}

ask() {
  printf '%s?%s %s ' "$C_LIT" "$C_OFF" "$1" >/dev/tty
  answer=""
  read -r answer </dev/tty || answer=""
  printf '%s' "$answer"
}

require_https() {
  case "$1" in
    https://*) ;;
    *) die "$2 must be an https:// URL (got $1)" ;;
  esac
}

valid_version() {
  case "$1" in
    latest) return 0 ;;
    *[!A-Za-z0-9._-]*|'') die "SYMBIOTE_VERSION has unexpected characters: $1" ;;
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
  say "system $os $arch"
}

choose_bin_dir() {
  if [ -n "$SYMBIOTE_BIN_DIR" ]; then return 0; fi
  if [ "$(id -u)" = 0 ]; then SYMBIOTE_BIN_DIR=/usr/local/bin; return 0; fi
  SYMBIOTE_BIN_DIR="$HOME/.local/bin"
  if can_ask; then
    printf '\n  1) %s  (just you, no sudo)\n  2) /usr/local/bin  (every user, needs sudo)\n\n' "$HOME/.local/bin" >/dev/tty
    case "$(ask 'Where should the symbiote command go? [1]')" in
      2) SYMBIOTE_BIN_DIR=/usr/local/bin ;;
      *) ;;
    esac
  fi
}

release_base() {
  if [ "$SYMBIOTE_VERSION" = latest ]; then
    printf '%s/releases/latest/download' "$SYMBIOTE_REPO"
  else
    printf '%s/releases/download/%s' "$SYMBIOTE_REPO" "$SYMBIOTE_VERSION"
  fi
}

fetch_release() {
  base="$(release_base)"
  say "downloading $ASSET ($SYMBIOTE_VERSION)"
  download "$base/$ASSET" "$TMP_DIR/symbiote" 2>/dev/null || return 1
  download "$base/$ASSET.sha256" "$TMP_DIR/symbiote.sha256" 2>/dev/null \
    || die "The release has $ASSET but no $ASSET.sha256, so it cannot be verified. Nothing was installed. Use --from-source to build it yourself."
  expected="$(cut -d ' ' -f 1 < "$TMP_DIR/symbiote.sha256" | tr -d '\r\n' | tr 'A-F' 'a-f')"
  printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$' || die "The published checksum for $ASSET is malformed. Nothing was installed."
  actual="$(sha256_of "$TMP_DIR/symbiote")"
  [ "$expected" = "$actual" ] || die "Checksum mismatch for $ASSET (expected $expected, got $actual). Nothing was installed."
  say "checksum verified ($actual)"
  chmod 755 "$TMP_DIR/symbiote"
  return 0
}

cargo_bin() {
  if has cargo; then command -v cargo; elif [ -x "$HOME/.cargo/bin/cargo" ]; then printf '%s' "$HOME/.cargo/bin/cargo"; fi
}

build_from_source() {
  require_https "$SYMBIOTE_REPO" SYMBIOTE_REPO
  has git || die "git is required to build from source."
  cargo="$(cargo_bin)"
  [ -n "$cargo" ] || die "Rust is required to build from source. Install it from https://rustup.rs (one command), then run this again."
  say "cloning $SYMBIOTE_REPO ($SYMBIOTE_REF)"
  git clone --quiet --depth 1 --branch "$SYMBIOTE_REF" "$SYMBIOTE_REPO.git" "$TMP_DIR/src"
  say "building with cargo (a few minutes)"
  "$cargo" build --release --locked -p symbioted --manifest-path "$TMP_DIR/src/rust/Cargo.toml"
  cp "$TMP_DIR/src/rust/target/release/symbiote" "$TMP_DIR/symbiote"
  chmod 755 "$TMP_DIR/symbiote"
}

install_binary() {
  dest="$SYMBIOTE_BIN_DIR/symbiote"
  if mkdir -p "$SYMBIOTE_BIN_DIR" 2>/dev/null && [ -w "$SYMBIOTE_BIN_DIR" ]; then
    mv -f "$TMP_DIR/symbiote" "$dest"
  else
    has sudo || die "$SYMBIOTE_BIN_DIR is not writable and sudo is missing. Use --bin-dir \"\$HOME/.local/bin\"."
    say "$SYMBIOTE_BIN_DIR needs root. This runs:"
    note "sudo install -m 0755 <downloaded symbiote> $dest"
    if can_ask; then
      case "$(ask 'Run it with sudo? [y/N]')" in
        y|Y|yes|YES) ;;
        *) die "Nothing was installed. Run again with --bin-dir \"\$HOME/.local/bin\"." ;;
      esac
    elif [ "$ASSUME_YES" = 0 ]; then
      die "$SYMBIOTE_BIN_DIR needs root and there is no terminal to ask. Use --yes to allow sudo, or --bin-dir."
    fi
    sudo install -m 0755 "$TMP_DIR/symbiote" "$dest"
  fi
  "$dest" version >/dev/null 2>&1 || die "The installed binary does not run on this system: $dest"
  say "installed $("$dest" version) at $dest"
  case ":$PATH:" in
    *":$SYMBIOTE_BIN_DIR:"*) ;;
    *) note "add $SYMBIOTE_BIN_DIR to your PATH to run symbiote from anywhere, for example:"
       note "  echo 'export PATH=\"$SYMBIOTE_BIN_DIR:\$PATH\"' >> ~/.profile" ;;
  esac
  SYMBIOTE_EXE="$dest"
}

hand_off() {
  if [ "$NO_SETUP" = 1 ]; then
    say "done. Run: symbiote setup"
    return 0
  fi
  if [ -t 1 ] && (exec </dev/tty) 2>/dev/null; then
    say "starting the setup wizard"
    cleanup
    exec "$SYMBIOTE_EXE" setup </dev/tty
  fi
  say "installed. No terminal is attached, so run the wizard yourself: symbiote setup"
  note "or non-interactively: symbiote setup --yes --upstream http://127.0.0.1:3000 --email you@example.com"
}

main() {
  parse_args "$@"
  trap cleanup EXIT INT TERM
  banner
  require_https "$SYMBIOTE_REPO" SYMBIOTE_REPO
  valid_version "$SYMBIOTE_VERSION"
  detect_target
  choose_bin_dir
  TMP_DIR="$(mktemp -d)"
  if [ "$FROM_SOURCE" = 1 ]; then
    build_from_source
  elif ! fetch_release; then
    note "no prebuilt $ASSET for $SYMBIOTE_VERSION; building from source instead"
    build_from_source
  fi
  install_binary
  hand_off
}

main "$@"
