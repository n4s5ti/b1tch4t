#!/usr/bin/env bash
# Type-check the SwiftPM `bitchat` target for iOS on Linux (xtool Xcode SDK).
# Compiles Swift sources only: no resources, extensions, signing, or runtime.
set -euo pipefail

die() { echo "linux-ios-typecheck: $*" >&2; exit 1; }

root=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd -P)

swift_path=$(command -v swift) || die "swift not found in PATH (expected e.g. ~/.local/bin/swift)"
swift_bin=$(dirname "$(readlink -f "$swift_path")")
[[ -x $swift_bin/swift ]] || die "no executable swift in $swift_bin"

xtool=${XDG_CONFIG_HOME:-$HOME/.config}/xtool/components
dev=${DEVELOPER_DIR:-$xtool/xcode/Xcode.app/Contents/Developer}
sdk=$dev/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk
res=$dev/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift
ms=$xtool/darwin-toolchain/bin/OpenAppleMacrosServer

[[ -d $sdk ]] || die "iPhoneOS SDK missing: $sdk (install it with 'xtool xcode install <Xcode.xip>' or set DEVELOPER_DIR)"
[[ -d $res ]] || die "Swift resource dir missing: $res (check DEVELOPER_DIR / xtool Xcode component)"
[[ -x $ms ]] || die "macro plugin not executable: $ms (install the xtool darwin-toolchain component)"
command -v flock >/dev/null || die "flock not found"

mkdir -p "$root/.build"
exec 9>"$root/.build/linux-ios-typecheck.lock"
flock 9

cfg=$root/bitchat/PrivateMesh.json
tmp=

cleanup() {
  # Remove the profile only if it is our unique temp file's inode, never a pre-existing one.
  if [[ -n $tmp && ! -L $cfg && $cfg -ef $tmp ]]; then rm -f -- "$cfg"; fi
  if [[ -n $tmp ]]; then rm -f -- "$tmp"; fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ ! -e $cfg && ! -L $cfg ]]; then
  command -v uuidgen >/dev/null || die "uuidgen not found (needed to generate a throwaway PrivateMesh.json)"
  tmp=$(mktemp "$root/.build/PrivateMesh.XXXXXX")
  service=$(uuidgen -r)
  characteristic=$(uuidgen -r)
  mesh=$(uuidgen -r)
  printf '{"service_uuid":"%s","characteristic_uuid":"%s","mesh_id":"%s"}\n' \
    "$service" "$characteristic" "$mesh" >"$tmp"
  ln -T -- "$tmp" "$cfg"   # atomic; fails rather than overwrite
fi

cd "$root"
env -i HOME="$HOME" PATH="$swift_bin:$HOME/.local/bin:/usr/bin:/bin" \
  swift build --build-system native --target bitchat \
  --triple arm64-apple-ios17.0 --sdk "$sdk" \
  -Xswiftc -resource-dir -Xswiftc "$res" \
  -Xswiftc -load-plugin-executable -Xswiftc "$ms#SwiftUIMacros,PreviewsMacros"
