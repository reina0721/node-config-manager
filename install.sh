#!/bin/sh
# Default: verified direct deployment of nodectl + pure-static /nc/ console.
# Initialize node data afterwards via Web /nc/setup or `nodectl setup --domain <domain> --execute`.
set -eu
umask 077
VERSION= PREFIX=/usr/local EXECUTE=no MODE=direct BUNDLE_DIR= CONFIG_DIR=/etc/dmit-node STATE_DIR=/var/lib/dmit-node TOKEN_FILE= WITH_ADMIN=yes ADMIN_PORT=443 EXPLICIT_ACTION=no
REPOSITORY=reina0721/node-config-manager
usage() { printf '%s\n' 'Usage: bash install.sh [--version vX.Y.Z] [--install-only --execute | --dry-run] [--wizard] [--switch-admin --admin-port PORT --execute] [--with-admin] [--prefix /usr/local] [--bundle-dir PATH] [--config-dir PATH] [--state-dir PATH]' 'Default (no action flag): verify and directly deploy nodectl + pure-static /nc/ bootstrap console without interactive prompts.' 'After deployment, initialize domain and node data in /nc/setup or via `sudo nodectl setup --domain <domain> --execute`.' 'Legacy --install-only/--execute/--dry-run install only the CLI binary; --wizard opts into interactive terminal setup.'; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }
while [ "$#" -gt 0 ]; do
  case "$1" in
    --version|--prefix|--bundle-dir|--config-dir|--state-dir|--token-file|--admin-port)
      [ "$#" -ge 2 ] || die "Missing value for $1"
      case "$1" in --version) VERSION=$2;; --prefix) PREFIX=$2;; --bundle-dir) BUNDLE_DIR=$2;; --config-dir) CONFIG_DIR=$2;; --state-dir) STATE_DIR=$2;; --token-file) TOKEN_FILE=$2;; --admin-port) ADMIN_PORT=$2;; esac
      shift 2;;
    --install-only) MODE=install; WITH_ADMIN=no; shift;;
    --wizard) MODE=wizard; shift;;
    --switch-admin) MODE=switch-admin; shift;;
    --execute) EXECUTE=yes; EXPLICIT_ACTION=yes; shift;;
    --dry-run) EXECUTE=no; EXPLICIT_ACTION=yes; shift;;
    --with-admin) WITH_ADMIN=yes; shift;;
    --help|-h) usage; exit 0;;
    *) die "Unknown option: $1";;
  esac
done
if [ "$MODE" = direct ] && [ "$EXPLICIT_ACTION" = yes ]; then MODE=install; fi
if [ "$MODE" = wizard ]; then
  [ -t 0 ] || die 'Interactive wizard requires a terminal; run without --wizard for direct deployment or use --install-only'
fi
if [ "$MODE" = direct ] || [ "$MODE" = wizard ]; then
  if [ "$(id -u)" != 0 ]; then
    command -v sudo >/dev/null 2>&1 || die 'Run this installer as root, or install sudo'
    [ -f "$0" ] && [ ! -L "$0" ] || die 'Download the installer to a regular file before elevation'
    set --
    if [ "$MODE" = wizard ]; then set -- "$@" --wizard; fi
    if [ "$WITH_ADMIN" = yes ]; then set -- "$@" --with-admin; fi
    exec sudo --preserve-env=http_proxy,https_proxy,all_proxy,no_proxy,HTTP_PROXY,HTTPS_PROXY,ALL_PROXY,NO_PROXY,CURL_CA_BUNDLE,SSL_CERT_FILE /bin/sh "$0" --version "$VERSION" --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" --bundle-dir "$BUNDLE_DIR" --token-file "$TOKEN_FILE" "$@"
  fi
  case "$(cat /etc/os-release)" in *'ID=debian'*|*'ID=ubuntu'*|*'ID="debian"'*|*'ID="ubuntu"'*) :;; *) die 'Automatic deployment requires Debian or Ubuntu';; esac
  [ -d /run/systemd/system ] || die 'A running systemd system is required'
  missing=no
  for tool in curl tar gzip sha256sum flock ip openssl; do command -v "$tool" >/dev/null 2>&1 || missing=yes; done
  if [ "$missing" = yes ] || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
    printf '%s\n' 'Preparing missing download/verification tools; services and DNS are not changed at this stage.'
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl tar gzip coreutils util-linux iproute2 openssl
  fi
  EXECUTE=yes
fi
if [ -z "$VERSION" ]; then
  [ -z "$BUNDLE_DIR" ] || die 'Offline installation requires --version'
  effective=$(curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --location --silent --show-error --connect-timeout 20 --max-time 1800 -o /dev/null -w '%{url_effective}' "https://github.com/$REPOSITORY/releases/latest")
  case "$effective" in "https://github.com/$REPOSITORY/releases/tag/"*) VERSION=${effective##*/};; *) die 'Unexpected latest-release redirect';; esac
fi
printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || die 'Specify an exact stable version: --version vX.Y.Z'
if [ "$MODE" = switch-admin ]; then
  [ "$EXECUTE" = yes ] && [ "$(id -u)" = 0 ] || die "Console switching requires root and --execute"
  printf '%s\n' "$ADMIN_PORT" | awk '/^[0-9]+$/ && ($0==443 || ($0>=1024 && $0<=65535)) {ok=1} END {exit !ok}' || die "Invalid console port"
fi
if [ "$WITH_ADMIN" = yes ]; then
  printf '%s\n' "$VERSION" | awk -F '[v.]' '{exit !(($2+0)>0 || ($3+0)>=6)}' || die 'Static admin requires v0.6.0 or newer'
fi
[ "$(uname -s)" = Linux ] || die 'Linux is required'
case "$(uname -m)" in x86_64|amd64) ARCH=x86_64;; aarch64|arm64) ARCH=aarch64;; *) die 'Unsupported CPU architecture';; esac
for value in "$PREFIX" "$CONFIG_DIR" "$STATE_DIR"; do
  case "$value" in /*) :;; *) die 'Paths must be absolute';; esac
  case "$value" in *'/../'*|*/..|*'/./'*|*/.|/|*'
'*) die 'Unsafe path';; esac
done
ASSET="nodectl-${VERSION}-${ARCH}-unknown-linux-gnu.tar.gz"
SIGNER=$REPOSITORY
# These exact releases predate the repository rename. Assets use the canonical URL.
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
# Validate every existing path component before creating directories.
check_tree() { p=$1; while [ "$p" != / ]; do check_dir "$p"; p=$(dirname "$p"); done; }
check_tree "$PREFIX"
check_tree "$PREFIX/bin"
check_tree "$PREFIX/lib/nodectl/versions"
mkdir -p "$PREFIX/bin" "$PREFIX/lib/nodectl/versions"
exec 9>"$PREFIX/lib/nodectl/install.lock"
flock -n 9 || die 'Another installation is running'
work=$(mktemp -d "$PREFIX/lib/nodectl/.install-XXXXXXXX")
stage=
switch_pending=no
restart_proxy=no
restart_share=no
restart_managed_backends() {
  result_backends=0
  if [ "$restart_proxy" = yes ]; then systemctl restart nodectl-proxy-access || result_backends=1; fi
  if [ "$restart_share" = yes ]; then systemctl restart nodectl-share || result_backends=1; fi
  return "$result_backends"
}
cleanup() {
  result=$?
  trap - EXIT HUP INT TERM
  if [ "$switch_pending" = yes ]; then
    recovered=no
    if restore_binary; then
      recovered=yes
      restart_managed_backends || recovered=no
      systemctl restart nodectl-admin || recovered=no
      if systemctl is-enabled --quiet nodectl-admin-nginx; then
        systemctl restart nodectl-admin-nginx || recovered=no
      fi
    fi
    if [ "$recovered" = yes ]; then
      printf '%s\n' 'Console activation failed; previous executable and services restored.' >&2
    else
      printf '%s\n' 'Console recovery failed; inspect the service journal and retained executable.' >&2
    fi
  fi
  rm -f "${stage:-$work/unused}"
  rm -rf "$work"
  exit "$result"
}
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
verify_manifest() {
  "$COSIGN" verify-blob --bundle "$work/SHA256SUMS.sigstore.json" \
    --certificate-identity "$IDENTITY" --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$work/SHA256SUMS" >/dev/null 2>&1
}
attempt=1
until verify_manifest; do
  [ "$MODE" = switch-admin ] && [ "$attempt" -lt 3 ] || die 'Release signature or workflow identity verification failed'
  attempt=$((attempt+1))
  sleep 2
done
get_asset "$ASSET"
expected=$(awk -v name="$ASSET" '$2 == name { print $1 }' "$work/SHA256SUMS")
[ "${#expected}" = 64 ] || die 'Missing or ambiguous asset digest'
printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' || die 'Invalid asset digest'
actual=$(sha256sum "$work/$ASSET" | cut -d ' ' -f 1)
[ "$expected" = "$actual" ] || die 'Archive digest mismatch'
# Extract only the executable; never expand archive paths as root.
[ "$(tar -tzf "$work/$ASSET" nodectl | wc -l)" -eq 1 ] || die 'Archive must contain one nodectl'
tar -xOzf "$work/$ASSET" nodectl > "$work/nodectl"
[ "$(od -An -tx1 -N6 "$work/nodectl" | tr -d ' \n')" = 7f454c460201 ] || die 'Expected a little-endian 64-bit ELF executable'
case "$ARCH" in x86_64) machine=3e00;; aarch64) machine=b700;; esac
[ "$(od -An -tx1 -j18 -N2 "$work/nodectl" | tr -d ' \n')" = "$machine" ] || die 'Binary CPU architecture mismatch'
chmod 0700 "$work/nodectl"
[ "$("$work/nodectl" --version)" = "nodectl ${VERSION#v}" ] || die 'Binary version mismatch'
"$work/nodectl" --help >/dev/null
"$work/nodectl" schema > "$work/schema.json"
if [ -d "$CONFIG_DIR" ]; then "$work/nodectl" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" validate >/dev/null || die 'Existing configuration incompatible; original binary preserved'; fi
dest="$PREFIX/bin/nodectl"
old_hash=
baseline=$(readlink "$STATE_DIR/current" 2>/dev/null || true)
if [ -e "$dest" ] || [ -L "$dest" ]; then
  [ -f "$dest" ] && [ ! -L "$dest" ] || die 'Installed binary must be a regular file'
  [ "$(stat -c %u "$dest")" = "$(id -u)" ] || die 'Installed binary ownership mismatch'
  [ -z "$(find "$dest" -maxdepth 0 -perm /022 -print)" ] || die 'Installed binary is writable by other users'
  old_hash=$(sha256sum "$dest" | cut -d ' ' -f 1)
  backup="$PREFIX/lib/nodectl/versions/$old_hash"
  if [ -e "$backup" ]; then [ "$(sha256sum "$backup" | cut -d ' ' -f 1)" = "$old_hash" ] || die 'Previous binary backup corrupted';
  else install -m 0755 "$dest" "$backup"; sync -f "$backup"; fi
  printf 'Previous binary retained: %s\n' "$backup"
fi
restore_binary() {
  [ "$(sha256sum "$dest" | cut -d ' ' -f 1)" = "$new_hash" ] || return 1
  if [ -n "$old_hash" ]; then
    [ "$(sha256sum "$PREFIX/lib/nodectl/versions/$old_hash" | cut -d ' ' -f 1)" = "$old_hash" ] || return 1
    stage=$(mktemp "$PREFIX/bin/.nodectl-restore-XXXXXXXX") || return 1
    install -m 0755 "$PREFIX/lib/nodectl/versions/$old_hash" "$stage" && sync -f "$stage" && mv -f "$stage" "$dest" || return 1
    stage=
  else
    rm -f "$dest" || return 1
  fi
  sync -f "$PREFIX/bin"
}
new_hash=$(sha256sum "$work/nodectl" | cut -d ' ' -f 1)
if [ "$MODE" = switch-admin ]; then
  [ -n "$old_hash" ] || die 'Console switch requires an existing installed executable'
  for pointer in current previous; do
    link=$(readlink "$STATE_DIR/$pointer" 2>/dev/null || true)
    if [ -n "$link" ]; then
      "$work/nodectl" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" diff "${link##*/}" >/dev/null ||
        die "Target version cannot read the $pointer node snapshot"
    fi
  done
  "$work/nodectl" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" admin install --archive "$work/$ASSET" --port "$ADMIN_PORT" >/dev/null
  if [ "$old_hash" != "$new_hash" ]; then
    if systemctl is-enabled --quiet nodectl-proxy-access; then restart_proxy=yes; fi
    if systemctl is-enabled --quiet nodectl-share; then restart_share=yes; fi
  fi
fi
stage=$(mktemp "$PREFIX/bin/.nodectl-XXXXXXXX")
install -m 0755 "$work/nodectl" "$stage"
sync -f "$stage"
mv -f "$stage" "$dest"
if [ "$MODE" = switch-admin ]; then switch_pending=yes; fi
sync -f "$PREFIX/bin"
stage=
printf 'Installed %s at %s\n' "$VERSION" "$dest"
if [ "$MODE" = switch-admin ]; then
  restart_managed_backends
  "$dest" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" admin install --archive "$work/$ASSET" --port "$ADMIN_PORT" --execute
  switch_pending=no
fi
if [ "$MODE" = direct ]; then
  "$dest" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" admin install --archive "$work/$ASSET" --bootstrap --execute >/dev/null
  if [ ! -f "$CONFIG_DIR/node.toml" ]; then
    init_token=$("$dest" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" admin init)
    printf '\n%s\n' 'Direct deployment complete. Initialize your domain in setup:'
    printf '  Admin token : %s\n' "$init_token"
    printf '  Web setup   : ssh -L 9080:127.0.0.1:9080 root@<VPS-IP>  ->  http://127.0.0.1:9080/nc/setup\n'
    printf '  CLI setup   : sudo %s setup --domain <your-domain> --execute\n' "$dest"
  else
    if systemctl is-enabled --quiet nodectl-proxy-access; then systemctl restart nodectl-proxy-access; fi
    if systemctl is-enabled --quiet nodectl-share; then systemctl restart nodectl-share; fi
    printf '%s\n' 'Upgrade complete; existing node configuration and credentials preserved.'
  fi
elif [ "$MODE" = wizard ]; then
  run_wizard() {
    if [ -n "$TOKEN_FILE" ]; then
      "$dest" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" deploy --wizard --token-file "$TOKEN_FILE" --execute
    else
      "$dest" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" deploy --wizard --execute
    fi
  }
  if run_wizard; then
    if [ "$WITH_ADMIN" = yes ]; then
      "$dest" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" admin install --archive "$work/$ASSET" --bootstrap --execute >/dev/null
    fi
    printf '%s\n' 'Installation and setup completed.'
  else
    result=$?
    [ "$(readlink "$STATE_DIR/current" 2>/dev/null || true)" = "$baseline" ] || die 'Deployment state changed; keep the compatible installed program and inspect recovery records'
    restore_binary || die 'Program changed or saved version could not be restored'
    printf '%s\n' 'Deployment cancelled or failed; original program and deployment preserved. Bootstrap packages may remain.' >&2
    exit "$result"
  fi
elif [ "$WITH_ADMIN" = yes ]; then
  "$dest" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" admin install --archive "$work/$ASSET" --execute
fi
