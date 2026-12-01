#!/usr/bin/env bash
# 本机构建、签名、公证 macOS 发布产物。
#
# 用法：
#   APPLE_ID=... APPLE_TEAM_ID=... APPLE_APP_SPECIFIC_PASSWORD=... \
#     scripts/release-macos.sh --version 0.3.5 --arch arm64
#
# 产物口径与 CI 一致：
#   relayup-rs-v<version>-macos-<arch>.tar.gz
#   relayup-rs-v<version>-macos-<arch>.dmg
#   SHA256SUMS-macos-<arch>.txt
set -euo pipefail

VERSION=""
ARCH=""
OUTPUT_DIR="dist"
IDENTITY=""

usage() {
    cat >&2 <<'USAGE'
usage: scripts/release-macos.sh --version <x.y.z> --arch <arm64|x86_64> [options]

options:
  --version <x.y.z>   release version without the leading "v" (required)
  --arch <arch>       arm64 or x86_64 (required)
  --output-dir <dir>  output directory (default: dist)
  --identity <name>   codesign identity (default: first "Developer ID Application")

environment:
  APPLE_ID, APPLE_TEAM_ID, APPLE_APP_SPECIFIC_PASSWORD  required for notarization
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION="${2:-}"; shift 2 ;;
        --arch) ARCH="${2:-}"; shift 2 ;;
        --output-dir) OUTPUT_DIR="${2:-}"; shift 2 ;;
        --identity) IDENTITY="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done

if [ -z "$VERSION" ] || [ -z "$ARCH" ]; then
    usage
    exit 2
fi
case "$ARCH" in
    arm64) TRIPLE="aarch64-apple-darwin" ;;
    x86_64) TRIPLE="x86_64-apple-darwin" ;;
    *) echo "--arch must be arm64 or x86_64" >&2; exit 2 ;;
esac

: "${APPLE_ID:?APPLE_ID is required}"
: "${APPLE_TEAM_ID:?APPLE_TEAM_ID is required}"
: "${APPLE_APP_SPECIFIC_PASSWORD:?APPLE_APP_SPECIFIC_PASSWORD is required}"

VERSION="${VERSION#v}"
TAG="v${VERSION}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# 与 CI 一样固定 target 目录，避免 .cargo/config.toml 把产物重定向到别处。
export CARGO_TARGET_DIR="$ROOT/target"

if [ -z "$IDENTITY" ]; then
    IDENTITY="$(security find-identity -v -p codesigning \
        | sed -n 's/.*"\(Developer ID Application:.*\)"/\1/p' | head -n1)"
fi
if [ -z "$IDENTITY" ]; then
    echo "no Developer ID Application identity found; pass --identity" >&2
    exit 1
fi

if ! rustup target list --installed | grep -qx "$TRIPLE"; then
    echo "missing Rust target $TRIPLE; run: rustup target add $TRIPLE" >&2
    exit 1
fi

BINS=(relayup relayup-updater relayup-helper relayup-boot relayup-demo-app relayup-service)
BUILD_DIR="$CARGO_TARGET_DIR/$TRIPLE/release"
NAME="relayup-rs-${TAG}-macos-${ARCH}"
STAGE="$OUTPUT_DIR/$NAME"
SUMS="SHA256SUMS-macos-${ARCH}.txt"

echo "==> building $NAME ($TRIPLE)"
cargo build --release --workspace --target "$TRIPLE"

for bin in "${BINS[@]}"; do
    if [ ! -x "$BUILD_DIR/$bin" ]; then
        echo "missing binary: $BUILD_DIR/$bin" >&2
        exit 1
    fi
    codesign --force --options runtime --timestamp --sign "$IDENTITY" "$BUILD_DIR/$bin"
    codesign --verify --strict --verbose=2 "$BUILD_DIR/$bin"
done

echo "==> staging $STAGE"
rm -rf "$STAGE"
mkdir -p "$STAGE/include"
for bin in "${BINS[@]}"; do
    cp "$BUILD_DIR/$bin" "$STAGE/"
done
cp README.md LICENSE-MIT LICENSE-APACHE "$STAGE/"
cp include/relayup.h "$STAGE/include/"

echo "==> packaging"
mkdir -p "$OUTPUT_DIR"
tar -C "$OUTPUT_DIR" -czf "$OUTPUT_DIR/$NAME.tar.gz" "$NAME"
hdiutil create -volname "$NAME" -srcfolder "$STAGE" -ov -format UDZO "$OUTPUT_DIR/$NAME.dmg"
codesign --force --timestamp --sign "$IDENTITY" "$OUTPUT_DIR/$NAME.dmg"

NOTARY_JSON="$(mktemp)"
trap 'rm -f "$NOTARY_JSON"' EXIT

echo "==> notarizing (notarytool --wait)"
xcrun notarytool submit "$OUTPUT_DIR/$NAME.dmg" \
    --apple-id "$APPLE_ID" \
    --team-id "$APPLE_TEAM_ID" \
    --password "$APPLE_APP_SPECIFIC_PASSWORD" \
    --wait --output-format json | tee "$NOTARY_JSON"
python3 - "$NOTARY_JSON" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    status = json.load(handle).get("status")
print(f"notarization status: {status}")
sys.exit(0 if status == "Accepted" else 1)
PY

echo "==> stapling and validating"
xcrun stapler staple "$OUTPUT_DIR/$NAME.dmg"
xcrun stapler validate "$OUTPUT_DIR/$NAME.dmg"
spctl --assess --type open --context context:primary-signature -v "$OUTPUT_DIR/$NAME.dmg"

echo "==> checksums"
(
    cd "$OUTPUT_DIR"
    shasum -a 256 "$NAME.tar.gz" "$NAME.dmg" > "$SUMS"
    cat "$SUMS"
)

cat <<EOF

built:
  $OUTPUT_DIR/$NAME.tar.gz
  $OUTPUT_DIR/$NAME.dmg
  $OUTPUT_DIR/$SUMS

upload to the existing GitHub Release:
  gh release upload ${TAG} "$OUTPUT_DIR/$NAME.tar.gz" "$OUTPUT_DIR/$NAME.dmg" "$OUTPUT_DIR/$SUMS"

after uploading, refresh the combined checksums and re-run the Gitee mirror:
  gh release download ${TAG} -p SHA256SUMS.txt -O /tmp/SHA256SUMS.txt
  cat "$OUTPUT_DIR/$SUMS" >> /tmp/SHA256SUMS.txt
  sort -k2 -o /tmp/SHA256SUMS.txt /tmp/SHA256SUMS.txt
  gh release upload ${TAG} /tmp/SHA256SUMS.txt --clobber
  gh workflow run gitee-mirror.yml -f tag=${TAG}
EOF
