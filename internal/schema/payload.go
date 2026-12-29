package schema

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
)

const (
	PostNone        = "none"
	PostFixFragUDP  = "fix_frag_udp"
	PostZeroUDPCsum = "zero_udp_csum"
	MaxBatchItems   = 100
)

// BoolPtr 回傳 bool 指標，便於區分 JSON 欄位是否明確指定。
func BoolPtr(v bool) *bool {
	return &v
}

// DerivePath 依既有檔名加上後綴並保留副檔名（正確處理含點目錄與 dotfile）。
func DerivePath(base, suffix string) string {
	name := filepath.Base(base)
	ext := filepath.Ext(name)
	if ext == "" || ext == name {
		return base + suffix + ".pcap"
	}
	return strings.TrimSuffix(base, ext) + suffix + ext
}

// RewriteCfg 定義 tcprewrite 封包改寫與純 Go UDP Checksum 後處理設定。
type RewriteCfg struct {
	DLT             string `json:"dlt"`
	SrcIPMap        string `json:"srcipmap"`
	DstIPMap        string `json:"dstipmap"`
	PNAT            string `json:"pnat"`
	EnetSMAC        string `json:"enet_smac"`
	EnetDMAC        string `json:"enet_dmac"`
	PortMap         string `json:"portmap"`
	MTU             int    `json:"mtu,omitempty"`
	MTUTrunc        bool   `json:"mtu_trunc,omitempty"`
	VLANStripPasses int    `json:"vlan_strip_passes"`
	VLANDel         bool   `json:"vlan_del,omitempty"` // 向下相容舊版設定
	FixCsum         bool   `json:"fixcsum"`
	ScapyPost       string `json:"scapy_post"`
}

// ReplayCfg 定義 tcpreplay 重放設定。
type ReplayCfg struct {
	Enabled    bool    `json:"enabled"`
	Interface  string  `json:"interface"`
	SpeedMode  string  `json:"speed_mode"`
	SpeedValue float64 `json:"speed_value"`
	Loop       int     `json:"loop"`
}

// JobPayload 對應單筆 job.json 設定結構。
type JobPayload struct {
	InputPcap   string     `json:"input_pcap"`
	OutputPcap  string     `json:"output_pcap"`
	CacheFile   string     `json:"cache_file"`
	UseTCPPrep  bool       `json:"use_tcpprep"`
	TCPPrepMode string     `json:"tcpprep_mode"`
	Rewrite     RewriteCfg `json:"rewrite"`
	Replay      ReplayCfg  `json:"replay"`
	DryRun      *bool      `json:"dry_run,omitempty"`
	Async       bool       `json:"async,omitempty"`
}

// IsDryRun 回傳是否為 Dry-Run 模式（省略欄位時預設 true，避免誤觸實跑）。
func (j JobPayload) IsDryRun() bool {
	if j.DryRun == nil {
		return true
	}
	return *j.DryRun
}

// BatchPayload 對應 POST /api/run-batch 請求內容。
type BatchPayload struct {
	Jobs   []JobPayload `json:"jobs"`
	DryRun *bool        `json:"dry_run,omitempty"`
	Async  bool         `json:"async,omitempty"`
}

// IsDryRun 回傳批次是否為 Dry-Run 模式（省略欄位時預設 true）。
func (b BatchPayload) IsDryRun() bool {
	if b.DryRun == nil {
		return true
	}
	return *b.DryRun
}

// Validate 檢查批次任務數量、dry_run 一致性與每筆子任務設定。
func (b *BatchPayload) Validate() error {
	if len(b.Jobs) == 0 {
		return errors.New("jobs 不可為空")
	}
	if len(b.Jobs) > MaxBatchItems {
		return fmt.Errorf("單次批次最多支援 %d 筆任務", MaxBatchItems)
	}
	batchDryRun := b.IsDryRun()
	b.DryRun = BoolPtr(batchDryRun)
	for i := range b.Jobs {
		if !batchDryRun && b.Jobs[i].DryRun != nil && *b.Jobs[i].DryRun {
			return fmt.Errorf("第 %d 筆任務設定 dry_run=true，與批次 dry_run=false 衝突", i+1)
		}
		b.Jobs[i].DryRun = BoolPtr(batchDryRun)
		if err := b.Jobs[i].Validate(); err != nil {
			return fmt.Errorf("第 %d 筆任務設定無效: %w", i+1, err)
		}
	}
	return nil
}

// VerifyRequest 對應 POST /api/verify 請求內容。
type VerifyRequest struct {
	PcapPath    string `json:"pcap_path"`
	SampleCount int    `json:"sample_count,omitempty"`
	CheckUDP    bool   `json:"check_udp"`
	CheckTCP    bool   `json:"check_tcp"`
}

// Validate 檢查驗證請求的路徑與抽樣數量。
func (r *VerifyRequest) Validate() error {
	r.PcapPath = strings.TrimSpace(r.PcapPath)
	if r.PcapPath == "" {
		return errors.New("pcap_path 不可為空")
	}
	if hasControlChars(r.PcapPath) {
		return errors.New("pcap_path 不可包含控制字元（NUL/CR/LF）")
	}
	if r.SampleCount < 0 || r.SampleCount > 50 {
		return fmt.Errorf("sample_count 必須介於 0 到 50 之間（收到 %d）", r.SampleCount)
	}
	return nil
}

// VerifyResult 封裝 capinfos -M 與 tshark 驗證結果。
type VerifyResult struct {
	PcapPath    string   `json:"pcap_path"`
	Capinfos    string   `json:"capinfos"`
	SampleLines []string `json:"sample_lines"`
	BadUDP      []string `json:"bad_udp"`
	BadTCP      []string `json:"bad_tcp"`
}

// IPCount 代表單一 IP 位址與其出現的封包數。
type IPCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

// PcapSummary 封裝純 Go 掃描 PCAP 取得的格式、VLAN 深度與前幾大來源／目的 IP 摘要。
type PcapSummary struct {
	Format       string    `json:"format"`
	LinkType     uint32    `json:"link_type,omitempty"`
	PacketCount  int       `json:"packet_count"`
	IPv4Packets  int       `json:"ipv4_packets"`
	MaxVLANDepth int       `json:"max_vlan_depth"`
	Truncated    bool      `json:"truncated,omitempty"`
	TopSrcIPs    []IPCount `json:"top_src_ips"`
	TopDstIPs    []IPCount `json:"top_dst_ips"`
}

// UploadResponse 對應 POST /api/upload 成功回傳內容。
type UploadResponse struct {
	OriginalName        string       `json:"original_name"`
	SavedPath           string       `json:"saved_path"`
	SuggestedOutputPath string       `json:"suggested_output_path"`
	SizeBytes           int64        `json:"size_bytes"`
	ConvertedFromPcapng bool         `json:"converted_from_pcapng"`
	Warning             string       `json:"warning,omitempty"`
	Summary             *PcapSummary `json:"summary,omitempty"`
}

// InspectRequest 對應 POST /api/inspect 請求內容。
type InspectRequest struct {
	PcapPath string `json:"pcap_path"`
}

// Validate 檢查掃描請求的路徑合法性。
func (r *InspectRequest) Validate() error {
	r.PcapPath = strings.TrimSpace(r.PcapPath)
	if r.PcapPath == "" {
		return errors.New("pcap_path 不可為空")
	}
	if hasControlChars(r.PcapPath) {
		return errors.New("pcap_path 不可包含控制字元（NUL/CR/LF）")
	}
	return nil
}

// RunResponse 對應同步或非同步執行回傳。
type RunResponse struct {
	JobID           string   `json:"job_id,omitempty"`
	Running         bool     `json:"running"`
	DryRun          bool     `json:"dry_run"`
	FinalOutputPath string   `json:"final_output_path,omitempty"`
	Logs            []string `json:"logs"`
}

// TaskStatus 對應 GET /api/status 回傳的背景任務狀態。
type TaskStatus struct {
	Running         bool     `json:"running"`
	JobID           string   `json:"job_id,omitempty"`
	Mode            string   `json:"mode,omitempty"`
	StartedAt       string   `json:"started_at,omitempty"`
	FinishedAt      string   `json:"finished_at,omitempty"`
	Canceled        bool     `json:"canceled"`
	Error           string   `json:"error,omitempty"`
	FinalOutputPath string   `json:"final_output_path,omitempty"`
	Logs            []string `json:"logs"`
}

// NetworkInterface 描述本機單一網路介面狀態。
type NetworkInterface struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac,omitempty"`
	IPv4      []string `json:"ipv4"`
	MTU       int      `json:"mtu"`
	Up        bool     `json:"up"`
	Loopback  bool     `json:"loopback"`
	IsDefault bool     `json:"is_default"`
}

// InterfacesResponse 對應 GET /api/interfaces 回傳內容。
type InterfacesResponse struct {
	DefaultInterface  string             `json:"default_interface"`
	DefaultGatewayIP  string             `json:"default_gateway_ip,omitempty"`
	DefaultGatewayMAC string             `json:"default_gateway_mac,omitempty"`
	Interfaces        []NetworkInterface `json:"interfaces"`
}

// Normalize 補齊預設值並處理舊版欄位向下相容（不靜默修正非法負數或越界值）。
func (j *JobPayload) Normalize() {
	j.InputPcap = strings.TrimSpace(j.InputPcap)
	j.OutputPcap = strings.TrimSpace(j.OutputPcap)
	j.CacheFile = strings.TrimSpace(j.CacheFile)
	j.TCPPrepMode = strings.TrimSpace(j.TCPPrepMode)
	if j.TCPPrepMode == "" {
		j.TCPPrepMode = "bridge"
	}

	j.Rewrite.DLT = strings.TrimSpace(j.Rewrite.DLT)
	j.Rewrite.SrcIPMap = strings.TrimSpace(j.Rewrite.SrcIPMap)
	j.Rewrite.DstIPMap = strings.TrimSpace(j.Rewrite.DstIPMap)
	j.Rewrite.PNAT = strings.TrimSpace(j.Rewrite.PNAT)
	j.Rewrite.EnetSMAC = strings.TrimSpace(j.Rewrite.EnetSMAC)
	j.Rewrite.EnetDMAC = strings.TrimSpace(j.Rewrite.EnetDMAC)
	j.Rewrite.PortMap = strings.TrimSpace(j.Rewrite.PortMap)
	if j.Rewrite.VLANStripPasses == 0 && j.Rewrite.VLANDel {
		j.Rewrite.VLANStripPasses = 1
	}
	j.Rewrite.ScapyPost = strings.TrimSpace(j.Rewrite.ScapyPost)
	if j.Rewrite.ScapyPost == "" {
		j.Rewrite.ScapyPost = PostNone
	}

	j.Replay.Interface = strings.TrimSpace(j.Replay.Interface)
	j.Replay.SpeedMode = strings.TrimSpace(j.Replay.SpeedMode)
	if j.Replay.SpeedMode == "" {
		j.Replay.SpeedMode = "original"
	}
	if j.DryRun == nil {
		j.DryRun = BoolPtr(true)
	}
}

// Validate 檢查單筆任務參數合法性與防覆蓋規則。
func (j *JobPayload) Validate() error {
	j.Normalize()

	if j.InputPcap == "" {
		return errors.New("input_pcap 不可為空")
	}
	if j.OutputPcap == "" {
		return errors.New("output_pcap 不可為空")
	}

	strChecks := []struct {
		name string
		val  string
	}{
		{"input_pcap", j.InputPcap},
		{"output_pcap", j.OutputPcap},
		{"cache_file", j.CacheFile},
		{"tcpprep_mode", j.TCPPrepMode},
		{"rewrite.dlt", j.Rewrite.DLT},
		{"rewrite.srcipmap", j.Rewrite.SrcIPMap},
		{"rewrite.dstipmap", j.Rewrite.DstIPMap},
		{"rewrite.pnat", j.Rewrite.PNAT},
		{"rewrite.enet_smac", j.Rewrite.EnetSMAC},
		{"rewrite.enet_dmac", j.Rewrite.EnetDMAC},
		{"rewrite.portmap", j.Rewrite.PortMap},
		{"rewrite.scapy_post", j.Rewrite.ScapyPost},
		{"replay.interface", j.Replay.Interface},
		{"replay.speed_mode", j.Replay.SpeedMode},
	}
	for _, c := range strChecks {
		if hasControlChars(c.val) {
			return fmt.Errorf("%s 不可包含控制字元（NUL/CR/LF）", c.name)
		}
	}

	inpAbs, err := filepath.Abs(j.InputPcap)
	if err != nil {
		return fmt.Errorf("無法解析 input_pcap 路徑: %w", err)
	}
	outAbs, err := filepath.Abs(j.OutputPcap)
	if err != nil {
		return fmt.Errorf("無法解析 output_pcap 路徑: %w", err)
	}
	if pathsCollide(inpAbs, outAbs) {
		return errors.New("output_pcap 不可與 input_pcap 相同，避免覆蓋原始 PCAP")
	}

	switch j.TCPPrepMode {
	case "bridge", "router", "client", "server", "first":
	default:
		return fmt.Errorf("不支援的 tcpprep_mode: %s", j.TCPPrepMode)
	}

	if j.UseTCPPrep {
		if j.CacheFile == "" {
			return errors.New("已啟用 use_tcpprep，但未指定 cache_file")
		}
		cacheAbs, err := filepath.Abs(j.CacheFile)
		if err != nil {
			return fmt.Errorf("無法解析 cache_file 路徑: %w", err)
		}
		if pathsCollide(cacheAbs, inpAbs) || pathsCollide(cacheAbs, outAbs) {
			return errors.New("cache_file 不可與 input_pcap 或 output_pcap 相同")
		}
	}

	switch j.Rewrite.DLT {
	case "", "enet", "raw", "hdlc", "jnpr_eth", "jnpr_ether", "pppserial", "user":
	default:
		return fmt.Errorf("不支援的 rewrite.dlt: %s", j.Rewrite.DLT)
	}

	if j.Rewrite.PNAT != "" && (j.Rewrite.SrcIPMap != "" || j.Rewrite.DstIPMap != "") {
		return errors.New("rewrite.pnat 不可與 srcipmap 或 dstipmap 同時使用（tcprewrite 限制）")
	}

	if j.Rewrite.MTU < 0 || j.Rewrite.MTU > 65535 {
		return fmt.Errorf("rewrite.mtu 必須介於 0 到 65535 之間（收到 %d）", j.Rewrite.MTU)
	}

	if j.Rewrite.VLANStripPasses < 0 || j.Rewrite.VLANStripPasses > 2 {
		return fmt.Errorf("rewrite.vlan_strip_passes 必須介於 0 到 2 之間（收到 %d）", j.Rewrite.VLANStripPasses)
	}

	switch j.Rewrite.ScapyPost {
	case PostNone, PostFixFragUDP, PostZeroUDPCsum:
	default:
		return fmt.Errorf("不支援的後處理模式: %s", j.Rewrite.ScapyPost)
	}

	if j.Rewrite.ScapyPost == PostFixFragUDP || j.Rewrite.ScapyPost == PostZeroUDPCsum {
		suffix := "_csum_fixed"
		if j.Rewrite.ScapyPost == PostZeroUDPCsum {
			suffix = "_zero_csum"
		}
		postOut := DerivePath(outAbs, suffix)
		if pathsCollide(postOut, inpAbs) || pathsCollide(postOut, outAbs) {
			return errors.New("UDP 後處理輸出路徑不可與 input_pcap 或 output_pcap 相同")
		}
	}

	if j.Replay.Loop < 0 {
		return fmt.Errorf("replay.loop 不可小於 0（0 代表無限迴圈重放，收到 %d）", j.Replay.Loop)
	}

	switch j.Replay.SpeedMode {
	case "original", "mbps", "pps", "multiplier", "topspeed":
	default:
		return fmt.Errorf("不支援的 replay.speed_mode: %s", j.Replay.SpeedMode)
	}

	if j.Replay.Enabled {
		if j.Replay.Interface == "" {
			return errors.New("已啟用 replay，但未指定輸出網卡介面（interface）")
		}
		switch j.Replay.SpeedMode {
		case "mbps", "multiplier":
			if math.IsNaN(j.Replay.SpeedValue) || math.IsInf(j.Replay.SpeedValue, 0) || j.Replay.SpeedValue <= 0 {
				return fmt.Errorf("replay.speed_mode=%s 時，speed_value 必須為大於 0 的有限數值", j.Replay.SpeedMode)
			}
		case "pps":
			if math.IsNaN(j.Replay.SpeedValue) || math.IsInf(j.Replay.SpeedValue, 0) || j.Replay.SpeedValue < 1 || j.Replay.SpeedValue > math.MaxInt32 {
				return errors.New("replay.speed_mode=pps 時，speed_value 必須介於 1 到 2147483647 之間")
			}
		}
	}

	return nil
}

func hasControlChars(s string) bool {
	return strings.ContainsAny(s, "\x00\r\n")
}

func pathsCollide(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	if ra, errA := filepath.EvalSymlinks(ca); errA == nil {
		if rb, errB := filepath.EvalSymlinks(cb); errB == nil && ra == rb {
			return true
		}
	}
	fiA, errA := os.Stat(ca)
	fiB, errB := os.Stat(cb)
	if errA == nil && errB == nil && os.SameFile(fiA, fiB) {
		return true
	}
	return false
}
