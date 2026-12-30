#!/bin/sh
# Verified POSIX installer for nodectl.
# Default: verify signature, install nodectl atomically, and delegate Day-0/upgrade
# lifecycle orchestration to `nodectl bootstrap`.
set -eu
umask 077

VERSION= PREFIX=/usr/local EXECUTE=no MODE=bootstrap BUNDLE_DIR=
CONFIG_DIR=/etc/dmit-node STATE_DIR=/var/lib/dmit-node
DOMAIN= BOOTSTRAP_PORT= EXPLICIT_ACTION=no
REPOSITORY=reina0721/node-config-manager

usage() {
  printf '%s\n' \
    'Usage: sh install.sh [--version vX.Y.Z] [--domain DOMAIN] [--bootstrap-port PORT] [--install-only --execute | --dry-run] [--prefix /usr/local] [--bundle-dir PATH] [--config-dir PATH] [--state-dir PATH]' \
    'Default: verify and install nodectl, then run `nodectl bootstrap` (prints a one-click /nc/setup#claim=... URL on fresh nodes, or performs an in-place upgrade on active nodes).' \
    'Pass --install-only --execute (or --execute / --dry-run) to install or preview only the CLI binary.'
}
die() { printf 'install: %s\n' "$*" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version|--prefix|--bundle-dir|--config-dir|--state-dir|--domain|--bootstrap-port)
      [ "$#" -ge 2 ] || die "Missing value for $1"
      case "$1" in
        --version) VERSION=$2;;
        --prefix) PREFIX=$2;;
        --bundle-dir) BUNDLE_DIR=$2;;
        --config-dir) CONFIG_DIR=$2;;
        --state-dir) STATE_DIR=$2;;
        --domain) DOMAIN=$2;;
        --bootstrap-port) BOOTSTRAP_PORT=$2;;
      esac
      shift 2;;
    --install-only) MODE=install; shift;;
    --execute) EXECUTE=yes; EXPLICIT_ACTION=yes; shift;;
    --dry-run) EXECUTE=no; EXPLICIT_ACTION=yes; shift;;
    --help|-h) usage; exit 0;;
    *) die "Unknown option: $1";;
  esac
done

if [ "$MODE" = bootstrap ] && [ "$EXPLICIT_ACTION" = yes ]; then MODE=install; fi

if [ "$MODE" = bootstrap ]; then
  if [ "$(id -u)" != 0 ]; then
    command -v sudo >/dev/null 2>&1 || die 'Run this installer as root, or install sudo'
    [ -f "$0" ] && [ ! -L "$0" ] || die 'Download the installer to a regular file before elevation'
    set -- --version "$VERSION" --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" --bundle-dir "$BUNDLE_DIR"
    if [ -n "$DOMAIN" ]; then set -- "$@" --domain "$DOMAIN"; fi
    if [ -n "$BOOTSTRAP_PORT" ]; then set -- "$@" --bootstrap-port "$BOOTSTRAP_PORT"; fi
    exec sudo --preserve-env=http_proxy,https_proxy,all_proxy,no_proxy,HTTP_PROXY,HTTPS_PROXY,ALL_PROXY,NO_PROXY,CURL_CA_BUNDLE,SSL_CERT_FILE /bin/sh "$0" "$@"
  fi
  case "$(cat /etc/os-release)" in *'ID=debian'*|*'ID=ubuntu'*|*'ID="debian"'*|*'ID="ubuntu"'*) :;; *) die 'Automatic bootstrap requires Debian or Ubuntu';; esac
  [ -d /run/systemd/system ] || die 'A running systemd system is required'
  missing=no
  for tool in curl tar gzip sha256sum flock openssl; do command -v "$tool" >/dev/null 2>&1 || missing=yes; done
  if [ "$missing" = yes ] || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl tar gzip coreutils util-linux openssl
  fi
  EXECUTE=yes
fi

if [ -z "$VERSION" ]; then
  [ -z "$BUNDLE_DIR" ] || die 'Offline installation requires --version'
  effective=$(curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --location --silent --show-error --connect-timeout 20 --max-time 1800 -o /dev/null -w '%{url_effective}' "https://github.com/$REPOSITORY/releases/latest")
  case "$effective" in "https://github.com/$REPOSITORY/releases/tag/"*) VERSION=${effective##*/};; *) die 'Unexpected latest-release redirect';; esac
fi
printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || die 'Specify an exact stable version: --version vX.Y.Z'
[ "$(uname -s)" = Linux ] || die 'Linux is required'
case "$(uname -m)" in x86_64|amd64) ARCH=x86_64;; aarch64|arm64) ARCH=aarch64;; *) die 'Unsupported CPU architecture';; esac

for value in "$PREFIX" "$CONFIG_DIR" "$STATE_DIR"; do
  case "$value" in /*) :;; *) die 'Paths must be absolute';; esac
  case "$value" in *'/../'*|*/..|*'/./'*|*/.|/|*'
'*) die 'Unsafe path';; esac
done

ASSET="nodectl-${VERSION}-${ARCH}-unknown-linux-gnu.tar.gz"
SIGNER=$REPOSITORY
case "$VERSION" in v0.6.[1-5]) SIGNER=reina0721/dmit-node-config;; esac
IDENTITY="https://github.com/$SIGNER/.github/workflows/release.yml@refs/tags/$VERSION"
printf 'Version: %s\nArchitecture: %s\nAsset: %s\nInstall: %s/bin/nodectl\nTrust: %s (GitHub OIDC)\n' "$VERSION" "$ARCH" "$ASSET" "$PREFIX" "$IDENTITY"
[ "$EXECUTE" = yes ] || { printf '%s\n' 'Preview only; rerun with --execute. No files or downloads changed.'; exit 0; }

for tool in curl sha256sum tar mktemp install flock sync od tr; do command -v "$tool" >/dev/null 2>&1 || die "Missing $tool; see docs/installation.md"; done
[ ! -e "$STATE_DIR/deployment.json" ] && [ ! -e "$STATE_DIR/transaction.json" ] && [ ! -e "$STATE_DIR/uninstall.json" ] || die 'Recover the interrupted lifecycle transaction before installing/upgrading'
[ ! -e "$STATE_DIR/admin-input.json" ] || die 'Recover the interrupted admin configuration transaction before installing/upgrading'
[ ! -e "$STATE_DIR/admin/shared-console.json" ] || die 'Recover the interrupted shared console installation before upgrading'

check_dir() {
  [ ! -L "$1" ] || die 'Refusing symbolic-link destination'
  if [ -e "$1" ]; then
    [ -d "$1" ] || die 'Destination parent must be a directory'
    [ "$(stat -c %u "$1")" = "$(id -u)" ] || die 'Destination is not owned by current user'
    [ -z "$(find "$1" -maxdepth 0 -perm /022 -print)" ] || die 'Destination writable by other users'
  fi
}
check_tree() { p=$1; while [ "$p" != / ]; do check_dir "$p"; p=$(dirname "$p"); done; }
check_tree "$PREFIX"
check_tree "$PREFIX/bin"
check_tree "$PREFIX/lib/nodectl/versions"
mkdir -p "$PREFIX/bin" "$PREFIX/lib/nodectl/versions"
exec 9>"$PREFIX/lib/nodectl/install.lock"
flock -n 9 || die 'Another installation is running'

work=$(mktemp -d "$PREFIX/lib/nodectl/.install-XXXXXXXX")
stage=
cleanup() { result=$?; trap - EXIT HUP INT TERM; rm -f "${stage:-$work/unused}"; rm -rf "$work"; exit "$result"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

case "$ARCH" in
  x86_64) cosign_arch=amd64; cosign_hash=4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71;;
  aarch64) cosign_arch=arm64; cosign_hash=c5d324e091826b0d7a78eb16fef316450b4eb9aaec045611c08ba06f5e73220a;;
esac
COSIGN=$(command -v cosign || true)
if [ -z "$COSIGN" ] || [ "$(sha256sum "$COSIGN" | cut -d ' ' -f 1)" != "$cosign_hash" ]; then
  COSIGN="$work/cosign"
  if [ -n "$BUNDLE_DIR" ]; then
    [ -f "$BUNDLE_DIR/cosign-linux-$cosign_arch" ] && [ ! -L "$BUNDLE_DIR/cosign-linux-$cosign_arch" ] || die 'Offline mode needs the pinned official cosign binary in PATH or bundle directory'
    cp "$BUNDLE_DIR/cosign-linux-$cosign_arch" "$COSIGN"
  else
    curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --location --silent --show-error --connect-timeout 20 --max-time 1800 --retry 2 --retry-all-errors "https://github.com/sigstore/cosign/releases/download/v3.1.3/cosign-linux-$cosign_arch" -o "$COSIGN"
  fi
  [ "$(sha256sum "$COSIGN" | cut -d ' ' -f 1)" = "$cosign_hash" ] || die 'Official cosign digest mismatch'
  chmod 0700 "$COSIGN"
fi

get_asset() {
  if [ -n "$BUNDLE_DIR" ]; then
    [ -f "$BUNDLE_DIR/$1" ] && [ ! -L "$BUNDLE_DIR/$1" ] || die 'Missing regular offline asset'
    cp "$BUNDLE_DIR/$1" "$work/$1"
  else
    curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --location --silent --show-error --connect-timeout 20 --max-time 1800 --retry 2 --retry-all-errors "https://github.com/$REPOSITORY/releases/download/$VERSION/$1" -o "$work/$1"
  fi
}

get_asset SHA256SUMS
get_asset SHA256SUMS.sigstore.json
"$COSIGN" verify-blob --bundle "$work/SHA256SUMS.sigstore.json" \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$work/SHA256SUMS" >/dev/null 2>&1 || die 'Release signature or workflow identity verification failed'

get_asset "$ASSET"
expected=$(awk -v name="$ASSET" '$2 == name { print $1 }' "$work/SHA256SUMS")
[ "${#expected}" = 64 ] || die 'Missing or ambiguous asset digest'
printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' || die 'Invalid asset digest'
[ "$expected" = "$(sha256sum "$work/$ASSET" | cut -d ' ' -f 1)" ] || die 'Archive digest mismatch'

[ "$(tar -tzf "$work/$ASSET" nodectl | wc -l)" -eq 1 ] || die 'Archive must contain one nodectl'
tar -xOzf "$work/$ASSET" nodectl > "$work/nodectl"
[ "$(od -An -tx1 -N6 "$work/nodectl" | tr -d ' \n')" = 7f454c460201 ] || die 'Expected a little-endian 64-bit ELF executable'
case "$ARCH" in x86_64) machine=3e00;; aarch64) machine=b700;; esac
[ "$(od -An -tx1 -j18 -N2 "$work/nodectl" | tr -d ' \n')" = "$machine" ] || die 'Binary CPU architecture mismatch'
chmod 0700 "$work/nodectl"
[ "$("$work/nodectl" --version)" = "nodectl ${VERSION#v}" ] || die 'Binary version mismatch'
"$work/nodectl" --help >/dev/null
"$work/nodectl" schema > "$work/schema.json"
if [ -f "$CONFIG_DIR/node.toml" ]; then "$work/nodectl" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" validate >/dev/null || die 'Existing configuration incompatible; original binary preserved'; fi

dest="$PREFIX/bin/nodectl"
if [ -e "$dest" ] || [ -L "$dest" ]; then
  [ -f "$dest" ] && [ ! -L "$dest" ] || die 'Installed binary must be a regular file'
  [ "$(stat -c %u "$dest")" = "$(id -u)" ] || die 'Installed binary ownership mismatch'
  [ -z "$(find "$dest" -maxdepth 0 -perm /022 -print)" ] || die 'Installed binary is writable by other users'
  old_hash=$(sha256sum "$dest" | cut -d ' ' -f 1)
  backup="$PREFIX/lib/nodectl/versions/$old_hash"
  if [ -e "$backup" ]; then [ "$(sha256sum "$backup" | cut -d ' ' -f 1)" = "$old_hash" ] || die 'Previous binary backup corrupted'
  else install -m 0755 "$dest" "$backup"; sync -f "$backup"; fi
  printf 'Previous binary retained: %s\n' "$backup"
fi

stage=$(mktemp "$PREFIX/bin/.nodectl-XXXXXXXX")
install -m 0755 "$work/nodectl" "$stage"
sync -f "$stage"
mv -f "$stage" "$dest"
sync -f "$PREFIX/bin"
stage=
printf 'Installed %s at %s\n' "$VERSION" "$dest"

if [ "$MODE" = bootstrap ]; then
  set -- --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" bootstrap --archive "$work/$ASSET"
  if [ -n "$DOMAIN" ]; then set -- "$@" --domain "$DOMAIN"; fi
  if [ -n "$BOOTSTRAP_PORT" ]; then set -- "$@" --bootstrap-port "$BOOTSTRAP_PORT"; fi
  "$dest" "$@"
fi
