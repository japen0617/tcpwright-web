# PCAP Rewrite & Replay 控制台（Go 分層架構單一執行檔）

純 Go 標準函式庫實作（**零第三方 Go 套件相依、零 Python／Scapy 相依**），對齊 [`japen0617/mib-analytics`](https://github.com/japen0617/mib-analytics) 分層架構設計。透過 `//go:embed` 將單檔網頁控制台 `tcprewrite_web_ui.html` 直接打包為單一靜態執行檔，支援 `tcpprep`、`tcprewrite`（含 QinQ 雙層 VLAN 兩段式剝離）、純 Go UDP Checksum 後處理、`tcpreplay` 以及 `capinfos`／`tshark` 驗證。

- **Go Module**：`pcap-console`
- **對應儲存庫**：`https://github.com/japen0617/tcpwright-web`

---

## 目錄

- [系統建立規格](#系統建立規格)
- [分層架構與目錄階層](#分層架構與目錄階層)
- [環境需求與編譯安裝](#環境需求與編譯安裝)
- [使用方式一：Web 控制台模式](#使用方式一web-控制台模式)
- [使用方式二：CLI 指令模式](#使用方式二cli-指令模式)
- [輔助指令與注意事項](#輔助指令與注意事項)

---

## 系統建立規格

### 1. 技術與執行環境規格

| 項目 | 規格說明 |
| :--- | :--- |
| 程式語言與版本 | Go `1.22+`（`go.mod` 宣告 `go 1.22`；已於 `go1.26.8 linux/amd64` 實測驗證） |
| 第三方 Go 套件 | **無**（完全使用 Go 標準函式庫，無 `go.sum`，支援離線編譯） |
| 前端封裝方式 | 單檔 `tcprewrite_web_ui.html` 透過 `//go:embed` 內嵌於執行檔（含離線 Fallback CSS） |
| 作業系統支援 | Linux（建議 Ubuntu 22.04 / 24.04 / 26.04 LTS；已於 `Ubuntu 26.04.1 LTS` 實測驗證） |
| 子程序管理 | 使用 POSIX `syscall.SysProcAttr{Setpgid: true}` 與 `syscall.Kill(-pid, syscall.SIGTERM)` 中止整個子程序群組 |
| PCAP 原生解析格式 | 純 Go `PatchUDPChecksums` 支援標準 `libpcap (.pcap)`，含 Big-Endian／Little-Endian 與微秒／奈秒 Magic Header（`0xa1b2c3d4`、`0xa1b23c4d`、`0xd4c3b2a1`、`0x4d3cb2a1`） |
| 支援 Linktype | Ethernet (`1`，支援多層 802.1Q / QinQ `0x8100` / `0x88a8` / `0x9100`)、Raw IP (`101`)、Linux SLL (`113`) |
| `pcapng` 處理 | 偵測到 `0x0a0d0d0a` 時拒絕直接修補，提示先執行 `editcap -F pcap in.pcapng out.pcap` 轉檔 |
| AppArmor 相容性 | 所有 `tshark` 讀取皆透過 stdin（`tshark -r -`）餵入，相容 Ubuntu 26.04 預設 `tshark` AppArmor profile |

### 2. 封包改寫與後處理規格

- **雙層 VLAN（QinQ）兩段式剝離**：當 `rewrite.vlan_strip_passes` 設為 `2` 時，執行計畫會自動拆成兩階段：
  1. **Pass 1**：建立系統暫存檔（`.pcap-console-vlan1-*.pcap`），僅執行 `tcprewrite --enet-vlan=del` 剝離外層 VLAN（避免未帶 `-c` cachefile 時重複改寫 MAC／Checksum），結束後由 `defer os.Remove` 自動清除。
  2. **Pass 2**：由暫存檔剝離內層 VLAN，並套用 IP／MAC／Port／MTU／FixCsum 等完整改寫參數輸出至 `output_pcap`。
- **純 Go UDP Checksum 後處理（`rewrite.scapy_post`）**：
  - `none`：不啟用（預設）。
  - `fix_frag_udp`：以 `tshark -o udp.check_checksum:TRUE -r - -Y "udp.checksum.status==0"` 取得分片 UDP 正確 Checksum，再以純 Go 寫回 IPv4 UDP 首片（`fragOff == 0`）Header（依 RFC 768，計算結果為 `0x0000` 時寫入 `0xFFFF`）。輸出檔名自動加上 `_csum_fixed` 後綴。
  - `zero_udp_csum`：於 `tcprewrite --fixcsum` 後將 IPv4 UDP Checksum 強制覆寫為 `0x0000`（用於 Zero/NULL UDP Checksum 攻擊模擬）。輸出檔名自動加上 `_zero_csum` 後綴。
- **支援參數與枚舉範圍**：

| 欄位路徑 | 合法值／範圍 | 預設值 | 對應工具旗標與說明 |
| :--- | :--- | :--- | :--- |
| `use_tcpprep` | `true` / `false` | `false` | 啟用時先執行 `tcpprep` 並於 `tcprewrite` 帶入 `-c <cache_file>` |
| `tcpprep_mode` | `bridge`、`router`、`client`、`server`、`first` | `bridge` | 對應 `tcpprep --auto=<mode>` |
| `rewrite.dlt` | `""`、`enet`、`raw`、`hdlc`、`jnpr_eth`、`jnpr_ether`、`pppserial`、`user` | `""` | 對應 `--dlt=<value>` |
| `rewrite.srcipmap` / `dstipmap` | CIDR 映射字串 | `""` | 對應 `--srcipmap=` / `--dstipmap=`（不可與 `pnat` 同時使用） |
| `rewrite.pnat` | CIDR 映射字串 | `""` | 對應 `--pnat=`（不可與 `srcipmap` / `dstipmap` 同時使用） |
| `rewrite.enet_smac` / `enet_dmac` | MAC 位址字串 | `""` | 對應 `--enet-smac=` / `--enet-dmac=` |
| `rewrite.portmap` | Port 映射字串（如 `8443:443`） | `""` | 對應 `--portmap=` |
| `rewrite.mtu` | `0..65535`（整數） | `0`（不指定） | `> 0` 時對應 `--mtu=<N>` |
| `rewrite.mtu_trunc` | `true` / `false` | `false` | `true` 時對應 `--mtu-trunc` |
| `rewrite.vlan_strip_passes` | `0`、`1`、`2` | `0` | `>= 1` 剝離 VLAN；`2` 自動拆為兩段式（向下相容舊欄位 `vlan_del: true` → `1`） |
| `rewrite.fixcsum` | `true` / `false` | `true`（前端預設） | 對應 `--fixcsum` |
| `rewrite.scapy_post` | `none`、`fix_frag_udp`、`zero_udp_csum` | `none` | 純 Go `libpcap` UDP Checksum 後處理模式 |
| `replay.enabled` | `true` / `false` | `false` | 啟用 `tcpreplay` 重放（需指定 `replay.interface`） |
| `replay.speed_mode` | `original`、`mbps`、`pps`、`multiplier`、`topspeed` | `original` | 對應原始時間戳、`--mbps`、`--pps`、`--multiplier`、`--topspeed` |
| `replay.speed_value` | 有限數值（`mbps`/`multiplier` > `0`；`pps` `1..2147483647`） | `50`（前端預設） | 拒絕 `NaN`、`Inf` 與越界數值 |
| `replay.loop` | 整數 `>= 0` | `0`（Go 零值；`1` 不帶 `--loop`） | `0` 代表無限迴圈重放；`!= 1` 時帶 `--loop=<N>` |
| `dry_run` | `true` / `false` | `true` | 省略時一律預設 `true`（僅預覽不實跑） |
| `async` | `true` / `false` | `false` | Web API 指定背景執行；若 `!dry_run && replay.enabled && replay.loop == 0` 會自動轉背景 |

### 3. 防呆驗證、資源上限與本機安全邊界

- **Dry-Run First**：Web API 與 CLI 省略 `dry_run` 時預設皆為 `true`；`BatchPayload` 會檢查子任務是否與批次層級 `dry_run` 衝突（批次為 `false` 時，子任務不可設為 `true`）。
- **嚴格 JSON 解碼**：後端與 CLI 皆啟用 `DisallowUnknownFields()`，且禁止 JSON 尾端夾帶額外資料。
- **路徑防覆蓋與字元檢查**：
  - 拒絕 `input_pcap == output_pcap`（含 symlink 解析與 `os.SameFile` hardlink 碰撞檢查）。
  - 拒絕 `cache_file` 或 UDP 後處理輸出檔（`_csum_fixed`／`_zero_csum`）與來源／輸出檔碰撞。
  - 拒絕路徑與參數欄位中的控制字元（NUL／CR／LF）。
- **驗證請求限制**：`POST /api/verify` 的 `sample_count` 須介於 `0..50`（`0` 時預設抽樣 `5` 筆）。
- **資源與逾時上限**：

| 常數 | 上限值 | 用途 |
| :--- | :--- | :--- |
| `maxBodyBytes` | `2 MiB` | HTTP JSON 請求本體上限 |
| `MaxBatchItems` | `100` 筆 | `POST /api/run-batch` 單次批次任務上限 |
| `maxLogLines` | `2000` 行 | Web 背景任務狀態（`/api/status`）日誌緩衝上限 |
| `maxRunLogLines` | `4000` 行 | 單筆 `runner.RunJob` 回傳日誌上限 |
| `maxStreamAllBytes` | `4 MiB` | 單一子程序輸出總串流上限（單行 `16 KiB`） |
| `maxPcapPacketBytes` | `1 MiB` | 純 Go PCAP 解析單封包長度上限，防止損毀檔造成 OOM |
| `ReadHeaderTimeout` | `10s` | HTTP 讀取標頭逾時 |
| `cmdWaitDelay` | `3s` | 子程序收到取消訊號後等待結束的寬限時間 |

- **本機安全邊界**：Web 伺服器**無帳號登入與路徑沙盒**，預設僅允許本機 loopback `Host`（`127.0.0.1`、`localhost`、`::1` 及非萬用監聽位址），且所有 `POST` 請求強制檢查 `Content-Type: application/json`、`Origin`（須與 `Host` 相符）與 `Sec-Fetch-Site`（僅允許 `same-origin`、`none` 或省略）。**請維持綁定 `127.0.0.1`，切勿直接對公網開放。**

---

## 分層架構與目錄階層

### 專案目錄樹

```text
pcap-console-go/
├── cmd/
│   └── pcap-console/
│       └── main.go              # 入口層：CLI / Web 雙模式、FlagSet、優雅停機與嚴格 JSON 解碼
├── internal/
│   ├── schema/
│   │   ├── payload.go           # 資料模型、Normalize()、Validate()、Dry-Run 預設與防覆蓋檢查
│   │   └── payload_test.go      # Schema 驗證、碰撞偵測與批次衝突單元測試
│   ├── runner/
│   │   ├── pipeline.go          # tcpprep / tcprewrite (QinQ 兩段) / 純 Go UDP Checksum / tcpreplay / verify
│   │   └── pipeline_test.go     # 管線組裝、合成 PCAP 修補與假工具 shim 單元測試
│   └── webui/
│       ├── server.go            # 純 net/http 伺服器、本機 Host/Origin 防護與背景任務中斷控管
│       └── server_test.go       # HTTP API、安全防護與非同步停止生命週期測試
├── webui_embed.go               # //go:embed tcprewrite_web_ui.html
├── tcprewrite_web_ui.html       # 內嵌單檔前端介面（支援 /api/* 串接與離線 Fallback CSS）
├── go.mod                       # module pcap-console, go 1.22（零第三方套件）
├── requirement.txt              # 最小安裝套件、版本說明與環境檢核清單
├── README.md                    # 專案規格、架構階層與 Web / CLI 使用說明
└── .gitignore                   # 忽略編譯產物、.pcap/.pcapng/.cache 與本機設定檔
```

### 模組分層職責與資料流向

```text
CLI (-config / -batch) ──┐
                         ├──> internal/schema (Normalize + Validate)
Web UI / HTTP API ───────┘              │
                                        ▼
                             internal/runner
                             ├── BuildPlan (確定性計畫與防呆)
                             ├── RunJob (執行 tcpprep / tcprewrite / tcpreplay 與即時串流)
                             ├── PatchUDPChecksums (純 Go libpcap 二進位修補)
                             └── VerifyPcap (capinfos -M + tshark stdin 檢測)
                                        │
                                        ▼
                             系統工具與即時日誌 / JSON 回傳
```

1. **入口與生命週期層（`cmd/pcap-console/main.go`）**：解析 `-web`、`-addr`、`-config`、`-batch`、`-dry-run` 參數並檢查互斥條件，透過 `signal.NotifyContext` 處理 `SIGINT`／`SIGTERM` 優雅停機。
2. **Schema 與驗證層（`internal/schema/`）**：統一管理 `JobPayload`、`BatchPayload`、`VerifyRequest`、`VerifyResult`、`RunResponse`、`TaskStatus`，負責預設值補齊、`vlan_del` 向下相容、路徑防覆蓋與邊界驗證。
3. **執行管線與純 Go PCAP 引擎層（`internal/runner/`）**：負責指令組裝、QinQ Pass 1 暫存檔自動建立與清除、子程序群組生命週期與串流輸出、純 Go `libpcap` UDP Checksum 修補，以及 `capinfos -M`／`tshark -r -` 驗證。
4. **Web API 與內嵌前端層（`internal/webui/`、`webui_embed.go`、`tcprewrite_web_ui.html`）**：提供純 `net/http` API、本機安全防護、以 `sync.Mutex` 與 `context.WithCancel` 管理單一併發背景任務，並將前端 HTML 靜態內嵌至單一執行檔。

---

## 環境需求與編譯安裝

完整最小安裝套件、相依函式庫與版本說明請見 [requirement.txt](requirement.txt)。

### 最小需求摘要

| 類別 | 套件 | 版本要求 | 實測驗證版本（Ubuntu 26.04.1 LTS） |
| :--- | :--- | :--- | :--- |
| 編譯期 | `golang-go`（Go 工具鏈） | `>= 1.22` | `go1.26.8 linux/amd64` |
| 執行期（必要） | `tcpreplay`（含 `tcpprep`、`tcprewrite`、`tcpreplay`） | 建議 `>= 4.3` | `4.5.2-1build1`（工具版本 `4.5.2`） |
| 執行期（驗證與分片修復） | `tshark`（帶入 `wireshark-common`，含 `tshark`、`capinfos`、`editcap`） | 建議 `>= 3.6` | `4.6.4-1`（工具版本 `4.6.4`） |

### 安裝系統套件（Ubuntu / Debian）

```bash
# 若僅執行預編譯單檔：
sudo apt update && sudo apt install -y tcpreplay tshark

# 若需從原始碼編譯建置：
sudo apt update && sudo apt install -y golang-go tcpreplay tshark
```

### 測試與編譯單一靜態執行檔

```bash
go vet ./...
go test -race -v -cover ./...
CGO_ENABLED=0 go build -o pcap-console ./cmd/pcap-console
```

---

## 使用方式一：Web 控制台模式

### 1. 啟動伺服器

```bash
# 一般模式（Dry-Run 預覽、tcprewrite 改寫、UDP 後處理與 tshark/capinfos 驗證）
./pcap-console -web -addr 127.0.0.1:8000

# 若需透過 Web UI 直接執行 tcpreplay 送出真實封包（或預先設定 CAP_NET_RAW）
sudo ./pcap-console -web -addr 127.0.0.1:8000
```

> 註：執行 `./pcap-console` 且未帶 `-config` 與 `-batch` 時，預設也會啟動 Web 控制台並監聽 `127.0.0.1:8000`。

### 2. 瀏覽器操作說明

開啟 `http://127.0.0.1:8000` 後，頂部狀態列會自動呼叫 `GET /api/health` 並顯示 5 項系統工具（`tcpprep`、`tcprewrite`、`tcpreplay`、`tshark`、`capinfos`）的就緒燈號：

- **參數設定**：
  - 內建 5 組快速範本：`Arbor TMS/APS（QinQ 兩段）`、`NDR 網段改寫 POC`、`雙向流量 Bridge 分流`、`VLAN 剝離 + 改 MAC`、`高流速重放`。
  - 支援匯入／下載 `job.json`，右側提供 4 個即時預覽頁籤：`Shell 指令`、`job.json`、`tshark 驗證`、`Go 後處理`。
  - 透過 **Dry-Run 預覽模式**核取方塊控制是否實際寫檔或重放；可一鍵觸發 **後端執行**（`/api/run`）、**中止**（`/api/stop`）與 **後端驗證 PCAP**（`/api/verify`）。
- **批次清單**：集中管理多筆任務設定，支援 **後端執行全部**（`/api/run-batch`）或匯出 `batch_jobs.json`、`run_batch.sh`。
- **Go 後端部署**：快速查看目錄架構、編譯指令、API 端點與安全邊界說明。

#### 純離線開啟 `tcprewrite_web_ui.html`

直接用瀏覽器雙擊開啟 `tcprewrite_web_ui.html`（未啟動 Go 後端）時：
- **可用功能**：範本切換、參數編輯與即時驗證、預覽 Shell 指令／`job.json`／`tshark` 驗證指令、匯入／匯出 `job.json`、`batch_jobs.json` 與 `run_batch.sh`、流程模擬預覽。
- **受限功能**：因偵測不到 Go 後端，**後端執行（`/api/run`）**、**後端執行全部（`/api/run-batch`）**、**中止（`/api/stop`）** 與 **後端驗證 PCAP（`/api/verify`）** 按鈕將維持停用狀態。

### 3. 內建 HTTP API 端點

| Method & Path | 說明 | 備註 |
| :--- | :--- | :--- |
| `GET /` | 回傳內嵌 `tcprewrite_web_ui.html` | 透過 `//go:embed` 直接提供 |
| `GET /api/health` | 檢查 5 項系統封包工具是否已安裝 | 回傳 `status` 與 `tools` 布林對照表 |
| `POST /api/run` | 執行單筆 `JobPayload` 任務 | 省略 `dry_run` 預設 `true`；`async: true` 或 `!dry_run && replay.enabled && replay.loop == 0` 自動轉背景任務（HTTP `202`） |
| `POST /api/run-batch` | 循序執行批次任務（上限 `100` 筆） | 請求格式為 `BatchPayload`：`{"jobs": [...], "dry_run": true, "async": false}`（與 CLI `-batch` 的純陣列不同） |
| `GET /api/status` | 查詢目前／最近一次背景任務進度與日誌 | 最多保留 `2000` 行日誌 |
| `POST /api/stop` | 中止進行中的背景重放或批次任務 | 對子程序群組送出 `SIGTERM` |
| `POST /api/verify` | 呼叫 `capinfos -M` 與 `tshark -r -` 驗證 PCAP | 回傳 `capinfos`、`sample_lines`、`bad_udp`、`bad_tcp` |

> 所有 `POST` 請求必須攜帶標頭 `Content-Type: application/json`。

#### `curl` 呼叫範例

```bash
# 1. 健康檢查與工具偵測
curl -s http://127.0.0.1:8000/api/health

# 2. 單筆任務 Dry-Run 預覽
curl -s -X POST http://127.0.0.1:8000/api/run \
  -H "Content-Type: application/json" \
  -d '{
    "input_pcap": "samples/origin.pcap",
    "output_pcap": "samples/out.pcap",
    "rewrite": {
      "dstipmap": "0.0.0.0/0:1.1.1.1/32",
      "vlan_strip_passes": 2,
      "fixcsum": true,
      "scapy_post": "fix_frag_udp"
    },
    "dry_run": true
  }'

# 3. 驗證輸出 PCAP（capinfos -M + UDP/TCP Checksum 檢查）
curl -s -X POST http://127.0.0.1:8000/api/verify \
  -H "Content-Type: application/json" \
  -d '{
    "pcap_path": "samples/out_csum_fixed.pcap",
    "sample_count": 5,
    "check_udp": true,
    "check_tcp": true
  }'
```

---

## 使用方式二：CLI 指令模式

適用於自動化腳本、`cron` 或 `systemd` 無頭執行。

### 1. CLI 旗標說明

| 旗標 | 預設值 | 說明 |
| :--- | :--- | :--- |
| `-web` | `false` | 啟動內建 Web 控制台伺服器（不可與 `-config` 或 `-batch` 併用） |
| `-addr` | `127.0.0.1:8000` | Web 控制台監聽位址與連接埠 |
| `-config` | `""` | 指定單筆 `job.json` 設定檔路徑（不可與 `-batch` 或 `-web` 併用） |
| `-batch` | `""` | 指定批次 `batch_jobs.json` 檔案路徑（不可與 `-config` 或 `-web` 併用） |
| `-dry-run` | `true` | 是否僅預覽計畫指令而不實際執行外部工具（會覆寫 JSON 中的 `dry_run`） |

> 不可帶入額外未定義的位置參數，否則程式會中止並回報錯誤。

### 2. 單筆模式（`-config`）

```bash
# Dry-Run 預覽執行計畫（預設 -dry-run=true）
./pcap-console -config job.json -dry-run=true

# 實際寫檔改寫（未啟用 tcpreplay 時不需 sudo）
./pcap-console -config job.json -dry-run=false

# 含 tcpreplay 真實重放封包
sudo ./pcap-console -config job.json -dry-run=false
```

`job.json` 完整範例：

```json
{
  "input_pcap": "samples/origin.pcap",
  "output_pcap": "samples/rewritten.pcap",
  "cache_file": "samples/origin.cache",
  "use_tcpprep": true,
  "tcpprep_mode": "bridge",
  "rewrite": {
    "dlt": "enet",
    "srcipmap": "10.0.0.0/8:172.16.10.0/24",
    "dstipmap": "192.168.1.0/24:172.16.20.0/24",
    "pnat": "",
    "enet_smac": "00:50:56:bb:94:61",
    "enet_dmac": "00:50:56:bb:cd:49",
    "portmap": "8443:443",
    "mtu": 1500,
    "mtu_trunc": true,
    "vlan_strip_passes": 2,
    "fixcsum": true,
    "scapy_post": "fix_frag_udp"
  },
  "replay": {
    "enabled": true,
    "interface": "eth1",
    "speed_mode": "mbps",
    "speed_value": 50,
    "loop": 10
  },
  "dry_run": true
}
```

### 3. 批次模式（`-batch`）

CLI `-batch` 讀取的 `batch_jobs.json` 為 **純 JSON 陣列**（`[]JobPayload`），與 HTTP API `POST /api/run-batch` 使用的物件格式（`BatchPayload`）不同。執行前會先預檢陣列內**所有任務**，避免跑一半才發現後續設定錯誤。

```bash
# 批次 Dry-Run 預檢與預覽
./pcap-console -batch batch_jobs.json -dry-run=true

# 批次實際執行與重放
sudo ./pcap-console -batch batch_jobs.json -dry-run=false
```

`batch_jobs.json` 範例：

```json
[
  {
    "input_pcap": "samples/case1.pcap",
    "output_pcap": "samples/case1_out.pcap",
    "rewrite": {
      "dstipmap": "0.0.0.0/0:1.1.1.1/32",
      "vlan_strip_passes": 1,
      "fixcsum": true,
      "scapy_post": "none"
    },
    "replay": { "enabled": false }
  },
  {
    "input_pcap": "samples/case2.pcap",
    "output_pcap": "samples/case2_out.pcap",
    "rewrite": {
      "dstipmap": "0.0.0.0/0:1.1.1.2/32",
      "vlan_strip_passes": 2,
      "fixcsum": true,
      "scapy_post": "zero_udp_csum"
    },
    "replay": {
      "enabled": true,
      "interface": "eth1",
      "speed_mode": "original",
      "loop": 1
    }
  }
]
```

---

## 輔助指令與注意事項

```bash
# 1. 將 .pcapng 轉換為標準 libpcap (.pcap) 以支援純 Go UDP Checksum 後處理
editcap -F pcap input.pcapng output.pcap

# 2. 讓 tcpreplay 免 sudo 即可發送封包（視環境資安政策評估使用）
sudo setcap cap_net_raw,cap_net_admin=eip $(which tcpreplay)

# 3. 查詢本機發送網卡 MAC（--enet-smac）與 Gateway Router MAC（--enet-dmac）
ip link
arp -an
```

- **權限區分**：`tcpprep`、`tcprewrite`、`tshark`、`capinfos` 與 `editcap` 皆不需要 root 權限；僅 `tcpreplay` 真實發送封包需要 `sudo` 或 `CAP_NET_RAW`／`CAP_NET_ADMIN`。
- **MTU 參數分離**：已依 `tcprewrite(1)` 規範拆分為 `rewrite.mtu`（整數，對應 `--mtu=<N>`）與 `rewrite.mtu_trunc`（布林，對應 `--mtu-trunc`）。
- **版本控管忽略規則**：`.gitignore` 已預設排除編譯後的 `pcap-console`、`*.pcap`、`*.pcapng`、`*.cache`、`job.json`、`batch_jobs.json` 與 `run_batch.sh`，避免大型封包或本機設定誤提交。
