#!/bin/bash
set -euo pipefail
target=${1:?target triple required}
repo_root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo_root"

version=$(cargo run --manifest-path backend/Cargo.toml --quiet --locked -p xtask -- version)
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
commit=${SOURCE_COMMIT:-$(git rev-parse HEAD)}
case "$target" in
  x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu) :;;
  *) echo 'Unsupported target' >&2; exit 1;;
esac

cargo build --manifest-path backend/Cargo.toml --release --locked --target "$target" -p nodectl
binary="${CARGO_TARGET_DIR:-backend/target}/$target/release/nodectl"
"$binary" --help >/dev/null
"$binary" schema > /tmp/nodectl-release-schema.json
diff -u backend/schemas/node.schema.json /tmp/nodectl-release-schema.json
cargo cyclonedx --manifest-path backend/crates/app/nodectl/Cargo.toml --format json --spec-version 1.5 --target "$target"

out="dist/nodectl-v$version-$target.tar.gz"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
install -m 0755 "$binary" "$work/nodectl"
cp LICENSE THIRD_PARTY.md "$work/"
if [ -f backend/crates/app/nodectl/nodectl.cdx.json ]; then
  cp backend/crates/app/nodectl/nodectl.cdx.json "$work/sbom.cdx.json"
else
  cp backend/nodectl.cdx.json "$work/sbom.cdx.json"
fi
test -s /opt/admin-static/webui-manifest.json
cp -R /opt/admin-static/webui "$work/webui"
cp /opt/admin-static/webui-manifest.json "$work/"
mkdir -p "$work/licenses"
cp LICENSE THIRD_PARTY.md "$work/licenses/"
printf 'version=%s\ntarget=%s\ncommit=%s\nrust=%s\nsource_date_epoch=%s\n' \
  "$version" "$target" "$commit" "$(rustc --version)" "$SOURCE_DATE_EPOCH" > "$work/BUILD-INFO"
printf 'libc=%s\ncyclonedx=%s\n' "$(getconf GNU_LIBC_VERSION)" "$(cargo cyclonedx --version)" >> "$work/BUILD-INFO"

mkdir -p dist
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  -C "$work" -czf "$out" \
  nodectl LICENSE THIRD_PARTY.md sbom.cdx.json BUILD-INFO licenses webui webui-manifest.json

tar -xOzf "$out" nodectl > "$work/verify-nodectl"
chmod 0700 "$work/verify-nodectl"
"$work/verify-nodectl" --help >/dev/null
"$work/verify-nodectl" schema | diff -u backend/schemas/node.schema.json -
printf '%s\n' "$out"
