#!/usr/bin/env bash
# ==============================================================================
# PCAP Rewrite & Replay 控制台 - Linux 跨架構單一靜態執行檔打包腳本
# 說明：以 CGO_ENABLED=0 編譯 linux/amd64 與 linux/arm64 靜態執行檔輸出至 dist/，
#       並產生 SHA256SUMS.txt，供未安裝 Go 的 Linux 設備直接下載執行。
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"

cd "${ROOT_DIR}"

if ! command -v go >/dev/null 2>&1; then
  echo "錯誤：找不到 go 指令，請先安裝 Go 工具鏈（>= 1.22）。" >&2
  exit 1
fi

if [[ ! -f "tcprewrite_web_ui.html" ]]; then
  echo "錯誤：找不到 tcprewrite_web_ui.html，無法內嵌前端網頁。" >&2
  exit 1
fi

VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo "dev")}"

mkdir -p "${DIST_DIR}"
rm -f \
  "${DIST_DIR}/pcap-console-linux-amd64" \
  "${DIST_DIR}/pcap-console-linux-arm64" \
  "${DIST_DIR}/SHA256SUMS.txt"

targets=(
  "linux amd64 pcap-console-linux-amd64"
  "linux arm64 pcap-console-linux-arm64"
)

for entry in "${targets[@]}"; do
  read -r target_os target_arch out_name <<< "${entry}"
  echo "正在編譯 ${target_os}/${target_arch} (${VERSION}) -> dist/${out_name} ..."
  CGO_ENABLED=0 GOOS="${target_os}" GOARCH="${target_arch}" \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o "${DIST_DIR}/${out_name}" ./cmd/pcap-console
done

cd "${DIST_DIR}"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum pcap-console-linux-amd64 pcap-console-linux-arm64 > SHA256SUMS.txt
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 pcap-console-linux-amd64 pcap-console-linux-arm64 > SHA256SUMS.txt
else
  echo "警告：找不到 sha256sum 或 shasum，略過產生 SHA256SUMS.txt。" >&2
fi

echo ""
echo "Linux 靜態執行檔編譯完成（版本：${VERSION}），產出檔案清單："
ls -lh "${DIST_DIR}"
if [[ -f "${DIST_DIR}/SHA256SUMS.txt" ]]; then
  echo ""
  echo "SHA256SUMS.txt："
  cat "${DIST_DIR}/SHA256SUMS.txt"
fi
