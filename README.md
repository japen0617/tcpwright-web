# PCAP Rewrite & Replay 控制台（Go 分層架構單一執行檔）

純 Go 標準函式庫實作（零第三方依賴），對齊 `mib-analytics` 分層設計，將網頁控制台直接透過 `//go:embed` 打包進單一靜態執行檔。

## 目錄結構
```text
pcap-console-go/
├── cmd/pcap-console/main.go     # CLI / Web 雙模式入口（含優雅停機與嚴格 JSON 解碼）
├── internal/
│   ├── schema/
│   │   ├── payload.go           # 資料模型、dry_run 預設 true、路徑防覆蓋與驗證
│   │   └── payload_test.go      # Schema 驗證單元測試
│   ├── runner/
│   │   ├── pipeline.go          # tcpprep / tcprewrite (QinQ 兩段+自動清暫存) / 純 Go UDP Checksum / tcpreplay / verify
│   │   └── pipeline_test.go     # 核心引擎與假工具 shim 單元測試
│   └── webui/
│       ├── server.go            # 純 net/http 伺服器、本機 Host/Origin 防護、背景任務中斷控管
│       └── server_test.go       # HTTP API 與安全防護單元測試
├── webui_embed.go               # //go:embed tcprewrite_web_ui.html
├── tcprewrite_web_ui.html       # 內嵌單一 HTML 前端（支援 /api/* 串接與離線 Fallback CSS）
├── go.mod
└── README.md
```

## 環境需求（Ubuntu / Linux）
- **Go 1.22+**（從原始碼建置需要）
- **封包工具套件**：
```bash
sudo apt install -y tcpreplay tshark
```
- **權限需求**：`tcpreplay` 發送真實封包需要 `sudo` 或 `CAP_NET_RAW`；`tcprewrite`、`tcpprep`、`tshark`、`capinfos` 不需要特權。
- **Ubuntu 26.04 AppArmor**：預設 `tshark` profile 可能限制讀取非 `/tmp` 路徑的 PCAP，本工具已改以 stdin（`tshark -r -`）餵入檔案以維持相容。
- **pcapng 轉檔**：純 Go `PatchUDPChecksums` 僅原生解析標準 `libpcap (.pcap)`，若來源為 `.pcapng` 請先執行 `editcap -F pcap in.pcapng out.pcap`。

## 測試與編譯
```bash
go vet ./...
go test -race -v -cover ./...
CGO_ENABLED=0 go build -o pcap-console ./cmd/pcap-console
```

## 執行模式
### 1. Web 控制台模式
```bash
./pcap-console -web -addr 127.0.0.1:8000
```
內嵌前端在透過 HTTP 開啟時會自動連線至 `/api/health` 偵測 5 項工具狀態，並提供「後端執行（`/api/run`）」、「批次執行（`/api/run-batch`）」、「中止任務（`/api/stop`）」與「驗證 PCAP（`/api/verify`）」。

內建 API 端點：
- `GET  /api/health` — 檢查 `tcpprep` / `tcprewrite` / `tcpreplay` / `tshark` / `capinfos` 是否已安裝
- `POST /api/run` — 執行單筆任務（省略 `dry_run` 時預設 `true`；僅當 `dry_run: false && replay.enabled && replay.loop == 0` 或 `async: true` 時自動轉背景可中斷任務）
- `POST /api/run-batch` — 循序執行批次任務（上限 100 筆；請求格式為 `BatchPayload`：`{"jobs": [...], "dry_run": true, "async": false}`，與 CLI `-batch` 的純陣列不同）
- `GET  /api/status` — 查詢目前背景任務進度與執行紀錄
- `POST /api/stop` — 中止進行中的重放或批次任務（對子程序群組送出 `SIGTERM`）
- `POST /api/verify` — 直接在後端執行 `capinfos -M` 與 `tshark`（`udp.checksum.status==0` / `tcp.checksum.status==0`）檢查

### 2. CLI 無頭模式（可搭配 cron / systemd）
```bash
# 單筆預覽與執行
./pcap-console -config job.json -dry-run=true
sudo ./pcap-console -config job.json -dry-run=false

# 批次執行（batch_jobs.json 為 []JobPayload 陣列；執行前會預檢所有任務）
sudo ./pcap-console -batch batch_jobs.json -dry-run=false
```

## 重要參數與本機安全說明
- **MTU 截斷**：已依 `tcprewrite(1)` 修正為分離欄位 `mtu`（整數，對應 `--mtu=<N>`）與 `mtu_trunc`（布林，對應 `--mtu-trunc`）。
- **個人本機安全邊界**：Web 伺服器**無帳號登入與路徑沙盒**，但預設僅允許本機 loopback `Host`（`127.0.0.1`、`localhost`、`::1`），且所有 `POST` 請求強制檢查 `Content-Type: application/json`、`Origin` 與 `Sec-Fetch-Site`。**請維持綁定 `127.0.0.1`，切勿直接對公網開放。**
