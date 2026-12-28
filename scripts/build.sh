#!/bin/sh
# Собирает плагин под обе архитектуры станций: dist/jarvis-plugin-arm64.zip и dist/jarvis-plugin-armv7.zip.
# Нужны: cargo + rustup-таргеты aarch64-unknown-linux-musl и armv7-unknown-linux-musleabihf, zig, cargo-zigbuild, python3.
set -eu

cd "$(dirname "$0")/.."
root=$PWD
out=$root/dist
target_dir=${CARGO_TARGET_DIR:-$root/target}

for tool in cargo cargo-zigbuild zig python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Не найдено: $tool (см. README, раздел «Сборка»)" >&2
        exit 1
    fi
done

mkdir -p "$out"

for arch in ${PLUGIN_ARCHES:-arm64 armv7}; do
    case "$arch" in
        arm64) target=aarch64-unknown-linux-musl ;;
        armv7) target=armv7-unknown-linux-musleabihf ;;
        *) echo "Неизвестная архитектура: $arch" >&2; exit 1 ;;
    esac
    echo "==> $arch ($target)"
    CARGO_TARGET_DIR="$target_dir" cargo zigbuild --locked --release --target "$target" -p plugin
    python3 - "$arch" "$target_dir/$target/release/plugin" "$out/jarvis-plugin-$arch.zip" "$root/plugin.json" <<'PY'
import json, os, sys, zipfile

arch, binary, path, manifest_path = sys.argv[1:]
with open(manifest_path, encoding="utf-8") as fh:
    manifest = json.load(fh)
manifest["arch"] = arch
main = manifest["main"]
assert manifest.get("kind") == "rust", "kind должен быть rust"
assert manifest.get("api") == 1, "api должен быть 1"
assert main == "plugin", "main должен быть plugin"
assert arch in ("arm64", "armv7"), arch

with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as package:
    package.writestr("plugin.json", json.dumps(manifest, ensure_ascii=False, indent=2))
    package.write(binary, main)

zipped = os.path.getsize(path)
unpacked = os.path.getsize(binary) + os.path.getsize(manifest_path)
limit_zip = 24 * 1024 * 1024
limit_unpacked = 48 * 1024 * 1024
if zipped > limit_zip:
    sys.exit(f"{path}: ZIP больше 24 МБ ({zipped} байт)")
if unpacked > limit_unpacked:
    sys.exit(f"{path}: распакованный пакет больше 48 МБ ({unpacked} байт)")
print(f"    jarvis-plugin-{arch}.zip: {zipped / 1048576:.2f} МБ (zip), бинарник {os.path.getsize(binary) / 1048576:.2f} МБ")
PY
done

(cd "$out" && sha256sum jarvis-plugin-arm64.zip jarvis-plugin-armv7.zip > SHA256SUMS)
cat "$out/SHA256SUMS"
