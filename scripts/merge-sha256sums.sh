#!/usr/bin/env bash
# 将本机构建的 macOS 产物补传到 GitHub Release，并把 macOS 的 SHA256SUMS
# 合并进 Release 的 SHA256SUMS.txt，最后可选触发 Gitee 镜像。
#
# 用法：
#   scripts/merge-sha256sums.sh --tag v0.3.5
#   scripts/merge-sha256sums.sh --tag v0.3.5 --skip-assets
#   scripts/merge-sha256sums.sh --tag v0.3.5 --dry-run
#   scripts/merge-sha256sums.sh --tag v0.3.5 --mirror
#
# 依赖：gh（已登录，具备 repo 权限）、awk、sort、find。
set -euo pipefail

TAG=""
REPO="LinYuwei82/relayup-rs"
DIST="dist"
SKIP_ASSETS=0
TRIGGER_MIRROR=0
DRY_RUN=0

usage() {
    cat >&2 <<'USAGE'
usage: scripts/merge-sha256sums.sh --tag <tag> [options]

options:
  --tag <tag>       release tag, e.g. v0.3.5 (required)
  --repo <owner/repo>  GitHub repo (default: LinYuwei82/relayup-rs)
  --dist <dir>      directory with macOS artifacts (default: dist)
  --skip-assets     only merge/upload SHA256SUMS.txt, do not upload tar.gz/dmg
  --mirror          trigger gitee-mirror.yml after the upload
  --dry-run         merge and print, but do not upload
  -h, --help        show this help
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --tag) TAG="${2:-}"; shift 2 ;;
        --repo) REPO="${2:-}"; shift 2 ;;
        --dist) DIST="${2:-}"; shift 2 ;;
        --skip-assets) SKIP_ASSETS=1; shift ;;
        --mirror) TRIGGER_MIRROR=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done

if [ -z "$TAG" ]; then
    usage
    exit 2
fi
if [ ! -d "$DIST" ]; then
    echo "dist directory not found: $DIST" >&2
    exit 1
fi

LOCAL_SUMS=()
while IFS= read -r line; do
    LOCAL_SUMS+=("$line")
done < <(find "$DIST" -maxdepth 1 -name 'SHA256SUMS-macos-*.txt' -print | sort)

if [ "${#LOCAL_SUMS[@]}" -eq 0 ]; then
    echo "no SHA256SUMS-macos-*.txt in $DIST" >&2
    exit 1
fi

MACOS_ASSETS=()
while IFS= read -r line; do
    MACOS_ASSETS+=("$line")
done < <(find "$DIST" -maxdepth 1 \
    \( -name "relayup-rs-${TAG}-macos-*.tar.gz" -o -name "relayup-rs-${TAG}-macos-*.dmg" \) \
    -print | sort)

if [ "${#MACOS_ASSETS[@]}" -eq 0 ]; then
    echo "no relayup-rs-${TAG}-macos-*.tar.gz/.dmg in $DIST" >&2
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "==> downloading existing SHA256SUMS.txt from ${REPO}@${TAG}"
gh release download "$TAG" --repo "$REPO" -p SHA256SUMS.txt -D "$TMP"

echo "==> merging checksums"
{
    # 本地 macOS 行放在前面：同名条目以本地为准，避免旧哈希残留。
    cat "${LOCAL_SUMS[@]}"
    cat "$TMP/SHA256SUMS.txt"
} | awk '
    {
        name = $2
        sub(/^\*/, "", name)
        if (!seen[name]++) print
    }
' | sort -k2 > "$TMP/SHA256SUMS.merged"

for asset in "${MACOS_ASSETS[@]}"; do
    base="$(basename "$asset")"
    if ! awk -v want="$base" '
        {
            name = $2
            sub(/^\*/, "", name)
            if (name == want) { found = 1; exit }
        }
        END { exit found ? 0 : 1 }
    ' "$TMP/SHA256SUMS.merged"; then
        echo "missing checksum for $base" >&2
        exit 1
    fi
done

mv "$TMP/SHA256SUMS.merged" "$TMP/SHA256SUMS.txt"

echo "==> merged SHA256SUMS.txt"
cat "$TMP/SHA256SUMS.txt"

if [ "$DRY_RUN" -eq 1 ]; then
    echo "==> dry run; nothing uploaded"
    exit 0
fi

if [ "$SKIP_ASSETS" -eq 0 ]; then
    echo "==> uploading macOS assets"
    gh release upload "$TAG" "${MACOS_ASSETS[@]}" "${LOCAL_SUMS[@]}" \
        --repo "$REPO" --clobber
else
    echo "==> skipping macOS asset upload"
fi

echo "==> uploading merged SHA256SUMS.txt"
gh release upload "$TAG" "$TMP/SHA256SUMS.txt" --repo "$REPO" --clobber

echo "==> release assets"
gh release view "$TAG" --repo "$REPO" --json assets --jq '.assets[].name'

if [ "$TRIGGER_MIRROR" -eq 1 ]; then
    echo "==> triggering gitee-mirror"
    gh workflow run gitee-mirror.yml -f tag="$TAG" --repo "$REPO"
    gh run list --workflow gitee-mirror.yml --repo "$REPO" -L 1
else
    echo "next: gh workflow run gitee-mirror.yml -f tag=${TAG} --repo ${REPO}"
fi
