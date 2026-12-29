package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pcap-console/internal/schema"
)

const (
	maxPcapPacketBytes  = 1 << 20 // 1 MiB 單封包上限，防止損毀檔造成 OOM
	maxStreamLineBytes  = 16 << 10
	maxStreamAllBytes   = 4 << 20
	maxRunLogLines      = 4000
	maxInspectPackets   = 200000
	maxInspectUniqueIPs = 50000
	maxInspectTopIPs    = 10
	cmdWaitDelay        = 3 * time.Second
)

// ErrEditcapNotFound 表示系統未安裝 editcap，無法自動將 .pcapng 轉換為標準 .pcap。
var ErrEditcapNotFound = errors.New("找不到 editcap 指令，無法自動將 .pcapng 轉換為 .pcap（請安裝 tshark / wireshark-common）")

// DerivePath 依既有檔名加上後綴並保留副檔名（委派給 schema.DerivePath 保持規則一致）。
func DerivePath(base, suffix string) string {
	return schema.DerivePath(base, suffix)
}

// DetectPcapFormatFromBytes 依檔案前 4 bytes Magic Header 判斷為標準 libpcap ("pcap") 或 pcapng ("pcapng")。
func DetectPcapFormatFromBytes(header []byte) (string, error) {
	if len(header) < 4 {
		return "", errors.New("檔案過小，無法識別 PCAP / PCAPNG 檔頭")
	}
	switch binary.BigEndian.Uint32(header[0:4]) {
	case 0xa1b2c3d4, 0xa1b23c4d, 0xd4c3b2a1, 0x4d3cb2a1:
		return "pcap", nil
	case 0x0a0d0d0a:
		return "pcapng", nil
	default:
		return "", errors.New("非有效的 libpcap (.pcap) 或 pcapng (.pcapng) 檔案格式")
	}
}

// DetectPcapFormat 讀取檔案開頭 Magic Header 判斷格式。
func DetectPcapFormat(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return "", errors.New("檔案過小，無法識別 PCAP / PCAPNG 檔頭")
	}
	return DetectPcapFormatFromBytes(hdr[:])
}

// ConvertPcapngToPcap 透過 editcap -F pcap 將 .pcapng 原子轉換為標準 libpcap (.pcap)。
func ConvertPcapngToPcap(ctx context.Context, srcPcapng, dstPcap string) error {
	if _, err := exec.LookPath("editcap"); err != nil {
		return ErrEditcapNotFound
	}
	srcAbs, err := filepath.Abs(srcPcapng)
	if err != nil {
		return fmt.Errorf("無法解析來源 pcapng 路徑: %w", err)
	}
	dstAbs, err := filepath.Abs(dstPcap)
	if err != nil {
		return fmt.Errorf("無法解析輸出 pcap 路徑: %w", err)
	}
	if srcAbs == dstAbs {
		return errors.New("轉換輸出路徑不可與來源 pcapng 相同")
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(dstAbs), ".pcap-console-conv-*.pcap")
	if err != nil {
		return fmt.Errorf("建立暫存轉檔失敗: %w", err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := runCommandCapture(ctx, []string{"editcap", "-F", "pcap", srcAbs, tmpPath}); err != nil {
		return fmt.Errorf("editcap 轉檔失敗: %w", err)
	}
	format, err := DetectPcapFormat(tmpPath)
	if err != nil || format != "pcap" {
		return fmt.Errorf("editcap 輸出並非有效的 libpcap 格式: %v", err)
	}
	if err := os.Rename(tmpPath, dstAbs); err != nil {
		return fmt.Errorf("寫入轉檔結果失敗: %w", err)
	}
	cleanup = false
	return nil
}

// InspectPcap 以純 Go 標準函式庫串流掃描標準 libpcap，回傳封包統計、最大 VLAN 層數與前幾大來源／目的 IP。
func InspectPcap(ctx context.Context, pcapPath string) (*schema.PcapSummary, error) {
	absPath, err := filepath.Abs(pcapPath)
	if err != nil {
		return nil, fmt.Errorf("無法解析 pcap 路徑: %w", err)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("找不到指定的 PCAP 檔案: %w", err)
	}
	if info.IsDir() {
		return nil, errors.New("pcap_path 指向目錄，請指定有效的 PCAP 檔案")
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64*1024)

	var gh [24]byte
	if _, err := io.ReadFull(br, gh[:]); err != nil {
		return nil, errors.New("檔案過小或無法讀取 PCAP Global Header")
	}
	format, err := DetectPcapFormatFromBytes(gh[0:4])
	if err != nil {
		return nil, err
	}
	summary := &schema.PcapSummary{
		Format:    format,
		TopSrcIPs: []schema.IPCount{},
		TopDstIPs: []schema.IPCount{},
	}
	if format == "pcapng" {
		return summary, nil
	}

	var order binary.ByteOrder
	switch binary.BigEndian.Uint32(gh[0:4]) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		order = binary.BigEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		order = binary.LittleEndian
	}
	linktype := order.Uint32(gh[20:24])
	summary.LinkType = linktype

	srcCounts := make(map[[4]byte]int)
	dstCounts := make(map[[4]byte]int)
	var ph [16]byte
	var buf []byte
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if summary.PacketCount >= maxInspectPackets {
			summary.Truncated = true
			break
		}
		_, err := io.ReadFull(br, ph[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			summary.Truncated = true
			break
		}
		inclLen := order.Uint32(ph[8:12])
		if inclLen > maxPcapPacketBytes {
			return nil, fmt.Errorf("封包長度 %d 超過安全上限 %d bytes（檔案可能已損毀）", inclLen, maxPcapPacketBytes)
		}
		if cap(buf) < int(inclLen) {
			buf = make([]byte, inclLen)
		}
		pkt := buf[:inclLen]
		if _, err := io.ReadFull(br, pkt); err != nil {
			summary.Truncated = true
			break
		}
		summary.PacketCount++

		ipStart, vlanDepth, ok := findIPv4OffsetWithVLAN(linktype, pkt)
		if vlanDepth > summary.MaxVLANDepth {
			summary.MaxVLANDepth = vlanDepth
		}
		if ok && len(pkt) >= ipStart+20 && (pkt[ipStart]>>4) == 4 {
			summary.IPv4Packets++
			var srcIP, dstIP [4]byte
			copy(srcIP[:], pkt[ipStart+12:ipStart+16])
			copy(dstIP[:], pkt[ipStart+16:ipStart+20])
			if _, exists := srcCounts[srcIP]; exists || len(srcCounts) < maxInspectUniqueIPs {
				srcCounts[srcIP]++
			} else {
				summary.Truncated = true
			}
			if _, exists := dstCounts[dstIP]; exists || len(dstCounts) < maxInspectUniqueIPs {
				dstCounts[dstIP]++
			} else {
				summary.Truncated = true
			}
		}
	}

	summary.TopSrcIPs = topIPCounts(srcCounts, maxInspectTopIPs)
	summary.TopDstIPs = topIPCounts(dstCounts, maxInspectTopIPs)
	return summary, nil
}

func topIPCounts(counts map[[4]byte]int, limit int) []schema.IPCount {
	out := make([]schema.IPCount, 0, len(counts))
	for ipBytes, cnt := range counts {
		out = append(out, schema.IPCount{
			IP:    netip.AddrFrom4(ipBytes).String(),
			Count: cnt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].IP < out[j].IP
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ToolAvailability 檢查系統是否已安裝相關封包工具。
func ToolAvailability() map[string]bool {
	tools := []string{"tcpprep", "tcprewrite", "tcpreplay", "tshark", "capinfos", "editcap"}
	res := make(map[string]bool, len(tools))
	for _, t := range tools {
		_, err := exec.LookPath(t)
		res[t] = err == nil
	}
	return res
}

// ListNetworkInterfaces 以純 Go 標準函式庫列舉本機網卡，並盡力從 /proc/net/route 與 /proc/net/arp 取得預設介面與 Gateway MAC。
func ListNetworkInterfaces() (*schema.InterfacesResponse, error) {
	rawIfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("列舉本機網路介面失敗: %w", err)
	}

	routeIface, gwIP := "", ""
	if f, err := os.Open("/proc/net/route"); err == nil {
		routeIface, gwIP = parseProcNetRoute(f)
		_ = f.Close()
	}
	gwMAC := ""
	if gwIP != "" {
		if f, err := os.Open("/proc/net/arp"); err == nil {
			gwMAC = parseProcNetARP(f, gwIP, routeIface)
			_ = f.Close()
		}
	}

	items := make([]schema.NetworkInterface, 0, len(rawIfaces))
	for _, iface := range rawIfaces {
		ipv4s := []string{}
		if addrs, err := iface.Addrs(); err == nil {
			for _, addr := range addrs {
				if ipNet, ok := addr.(*net.IPNet); ok {
					if v4 := ipNet.IP.To4(); v4 != nil {
						ipv4s = append(ipv4s, v4.String())
					}
				}
			}
		}
		items = append(items, schema.NetworkInterface{
			Name:     iface.Name,
			MAC:      strings.ToLower(iface.HardwareAddr.String()),
			IPv4:     ipv4s,
			MTU:      iface.MTU,
			Up:       (iface.Flags & net.FlagUp) != 0,
			Loopback: (iface.Flags & net.FlagLoopback) != 0,
		})
	}

	defaultIdx := pickDefaultInterfaceIndex(items, routeIface)
	defaultName := ""
	if defaultIdx >= 0 {
		items[defaultIdx].IsDefault = true
		defaultName = items[defaultIdx].Name
	}

	sort.Slice(items, func(i, j int) bool {
		ri, rj := ifaceSortRank(items[i]), ifaceSortRank(items[j])
		if ri != rj {
			return ri < rj
		}
		return items[i].Name < items[j].Name
	})

	return &schema.InterfacesResponse{
		DefaultInterface:  defaultName,
		DefaultGatewayIP:  gwIP,
		DefaultGatewayMAC: gwMAC,
		Interfaces:        items,
	}, nil
}

func isVirtualInterfaceName(name string) bool {
	return strings.HasPrefix(name, "docker") ||
		strings.HasPrefix(name, "veth") ||
		strings.HasPrefix(name, "virbr") ||
		strings.HasPrefix(name, "br-")
}

func pickDefaultInterfaceIndex(items []schema.NetworkInterface, routeIface string) int {
	if routeIface != "" {
		for i, it := range items {
			if it.Name == routeIface && it.Up && !it.Loopback {
				return i
			}
		}
	}
	for i, it := range items {
		if it.Up && !it.Loopback && len(it.IPv4) > 0 && !isVirtualInterfaceName(it.Name) {
			return i
		}
	}
	for i, it := range items {
		if it.Up && !it.Loopback && len(it.IPv4) > 0 {
			return i
		}
	}
	for i, it := range items {
		if it.Up && !it.Loopback {
			return i
		}
	}
	for i, it := range items {
		if !it.Loopback {
			return i
		}
	}
	if len(items) > 0 {
		return 0
	}
	return -1
}

func ifaceSortRank(it schema.NetworkInterface) int {
	switch {
	case it.IsDefault:
		return 0
	case !it.Loopback && it.Up && len(it.IPv4) > 0:
		return 1
	case !it.Loopback && it.Up:
		return 2
	case !it.Loopback:
		return 3
	default:
		return 4
	}
}

func parseProcNetRoute(r io.Reader) (string, string) {
	sc := bufio.NewScanner(r)
	if !sc.Scan() {
		return "", ""
	}
	found := false
	bestMetric := 0
	bestIface := ""
	bestGW := ""
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		if fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || (flags&0x1) == 0 {
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil {
			continue
		}
		if !found || metric < bestMetric {
			found = true
			bestMetric = metric
			bestIface = fields[0]
			gwVal, gwErr := strconv.ParseUint(fields[2], 16, 32)
			if gwErr == nil && gwVal != 0 {
				var b [4]byte
				binary.NativeEndian.PutUint32(b[:], uint32(gwVal))
				bestGW = netip.AddrFrom4(b).String()
			} else {
				bestGW = ""
			}
		}
	}
	return bestIface, bestGW
}

func parseProcNetARP(r io.Reader, targetIP, targetDev string) string {
	sc := bufio.NewScanner(r)
	if !sc.Scan() {
		return ""
	}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		if fields[0] != targetIP {
			continue
		}
		if targetDev != "" && fields[5] != targetDev {
			continue
		}
		flags, err := strconv.ParseUint(fields[2], 0, 32)
		if err != nil || (flags&0x2) == 0 {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(fields[3]))
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		return mac
	}
	return ""
}

// Plan 記錄單筆任務拆分後的各階段指令與後處理步驟。
type Plan struct {
	PrePostCmds          [][]string
	CachePath            string
	Pass1TempPlaceholder string
	PostMode             string
	PostInPath           string
	PostOutPath          string
	ReplayCmd            []string
	FinalOutPath         string
}

type udpFlowKey struct {
	srcIP   [4]byte
	dstIP   [4]byte
	ipID    uint16
	srcPort uint16
	dstPort uint16
}

// BuildPlan 依 JobPayload 組出完整執行計畫（不執行外部指令，方便單元測試）。
func BuildPlan(job schema.JobPayload) (*Plan, error) {
	if err := job.Validate(); err != nil {
		return nil, err
	}
	inp, err := filepath.Abs(job.InputPcap)
	if err != nil {
		return nil, err
	}
	out, err := filepath.Abs(job.OutputPcap)
	if err != nil {
		return nil, err
	}

	plan := &Plan{
		PostMode:     job.Rewrite.ScapyPost,
		FinalOutPath: out,
	}

	var cacheAbs string
	if job.UseTCPPrep && job.CacheFile != "" {
		cacheAbs, err = filepath.Abs(job.CacheFile)
		if err != nil {
			return nil, err
		}
		plan.CachePath = cacheAbs
		plan.PrePostCmds = append(plan.PrePostCmds, []string{
			"tcpprep", "--auto=" + job.TCPPrepMode, "-i", inp, "-o", cacheAbs,
		})
	}

	srcForFinal := inp
	passes := job.Rewrite.VLANStripPasses
	if passes >= 2 {
		mid := DerivePath(out, "_vlan_pass1")
		// Pass 1 僅剝離外層 VLAN，避免未帶 -c cachefile 時重複改寫雙向 MAC 或 Checksum
		p1 := []string{"tcprewrite", "--enet-vlan=del", "--infile=" + inp, "--outfile=" + mid}
		plan.PrePostCmds = append(plan.PrePostCmds, p1)
		plan.Pass1TempPlaceholder = mid
		srcForFinal = mid
	}

	rw := []string{"tcprewrite"}
	if job.UseTCPPrep && cacheAbs != "" {
		rw = append(rw, "-c", cacheAbs)
	}
	if job.Rewrite.DLT != "" {
		rw = append(rw, "--dlt="+job.Rewrite.DLT)
	}
	if job.Rewrite.SrcIPMap != "" {
		rw = append(rw, "--srcipmap="+job.Rewrite.SrcIPMap)
	}
	if job.Rewrite.DstIPMap != "" {
		rw = append(rw, "--dstipmap="+job.Rewrite.DstIPMap)
	}
	if job.Rewrite.PNAT != "" {
		rw = append(rw, "--pnat="+job.Rewrite.PNAT)
	}
	if job.Rewrite.EnetDMAC != "" {
		rw = append(rw, "--enet-dmac="+job.Rewrite.EnetDMAC)
	}
	if job.Rewrite.EnetSMAC != "" {
		rw = append(rw, "--enet-smac="+job.Rewrite.EnetSMAC)
	}
	if job.Rewrite.PortMap != "" {
		rw = append(rw, "--portmap="+job.Rewrite.PortMap)
	}
	if passes >= 1 {
		rw = append(rw, "--enet-vlan=del")
	}
	if job.Rewrite.MTU > 0 {
		rw = append(rw, fmt.Sprintf("--mtu=%d", job.Rewrite.MTU))
	}
	if job.Rewrite.MTUTrunc {
		rw = append(rw, "--mtu-trunc")
	}
	if job.Rewrite.FixCsum {
		rw = append(rw, "--fixcsum")
	}
	rw = append(rw, "--infile="+srcForFinal, "--outfile="+out)
	plan.PrePostCmds = append(plan.PrePostCmds, rw)

	if job.Rewrite.ScapyPost == schema.PostFixFragUDP || job.Rewrite.ScapyPost == schema.PostZeroUDPCsum {
		suffix := "_csum_fixed"
		if job.Rewrite.ScapyPost == schema.PostZeroUDPCsum {
			suffix = "_zero_csum"
		}
		plan.PostInPath = out
		plan.PostOutPath = DerivePath(out, suffix)
		plan.FinalOutPath = plan.PostOutPath
	}

	if job.Replay.Enabled {
		rp := []string{"tcpreplay", "--intf1=" + job.Replay.Interface}
		switch job.Replay.SpeedMode {
		case "mbps":
			if job.Replay.SpeedValue > 0 {
				rp = append(rp, fmt.Sprintf("--mbps=%g", job.Replay.SpeedValue))
			}
		case "pps":
			if job.Replay.SpeedValue >= 1 {
				rp = append(rp, fmt.Sprintf("--pps=%d", int(math.Round(job.Replay.SpeedValue))))
			}
		case "multiplier":
			if job.Replay.SpeedValue > 0 {
				rp = append(rp, fmt.Sprintf("--multiplier=%g", job.Replay.SpeedValue))
			}
		case "topspeed":
			rp = append(rp, "--topspeed")
		}
		if job.Replay.Loop != 1 {
			rp = append(rp, fmt.Sprintf("--loop=%d", job.Replay.Loop))
		}
		rp = append(rp, plan.FinalOutPath)
		plan.ReplayCmd = rp
	}

	return plan, nil
}

// RunJob 執行單筆任務，透過 ctx 支援中途取消，並逐行串流輸出至 onLog。
func RunJob(ctx context.Context, job schema.JobPayload, onLog func(string)) ([]string, error) {
	plan, err := BuildPlan(job)
	if err != nil {
		return nil, err
	}
	dryRun := job.IsDryRun()

	var logs []string
	emit := func(line string) {
		if len(logs) < maxRunLogLines {
			logs = append(logs, line)
		}
		if onLog != nil {
			onLog(line)
		}
	}

	cmds := cloneCmds(plan.PrePostCmds)
	baseOut := plan.FinalOutPath
	if plan.PostInPath != "" {
		baseOut = plan.PostInPath
	}
	if !dryRun {
		dirsToEnsure := []string{filepath.Dir(baseOut)}
		if plan.CachePath != "" {
			dirsToEnsure = append(dirsToEnsure, filepath.Dir(plan.CachePath))
		}
		if plan.PostOutPath != "" {
			dirsToEnsure = append(dirsToEnsure, filepath.Dir(plan.PostOutPath))
		}
		for _, d := range dirsToEnsure {
			if err := os.MkdirAll(d, 0o755); err != nil {
				return logs, fmt.Errorf("建立輸出或快取目錄 %s 失敗: %w", d, err)
			}
		}

		inpAbs, err := filepath.Abs(job.InputPcap)
		if err != nil {
			return logs, err
		}
		format, fmtErr := DetectPcapFormat(inpAbs)
		if fmtErr != nil {
			return logs, fmt.Errorf("檢查來源 PCAP 格式失敗: %w", fmtErr)
		}
		if format == "pcapng" {
			convFile, err := os.CreateTemp(filepath.Dir(baseOut), ".pcap-console-pcapng-*.pcap")
			if err != nil {
				return logs, fmt.Errorf("建立 pcapng 暫存轉檔失敗: %w", err)
			}
			convPath := convFile.Name()
			_ = convFile.Close()
			defer os.Remove(convPath)

			if err := ConvertPcapngToPcap(ctx, inpAbs, convPath); err != nil {
				return logs, err
			}
			emit("[INFO] 偵測到 .pcapng，已透過 editcap 自動轉為暫存 .pcap 進行處理")
			oldInArg := "--infile=" + inpAbs
			for i := range cmds {
				for j := range cmds[i] {
					if cmds[i][j] == oldInArg {
						cmds[i][j] = "--infile=" + convPath
					} else if cmds[i][0] == "tcpprep" && j > 0 && cmds[i][j-1] == "-i" && cmds[i][j] == inpAbs {
						cmds[i][j] = convPath
					}
				}
			}
		}
	}
	if !dryRun && plan.Pass1TempPlaceholder != "" {
		tmpFile, err := os.CreateTemp(filepath.Dir(baseOut), ".pcap-console-vlan1-*.pcap")
		if err != nil {
			return logs, fmt.Errorf("建立 QinQ Pass 1 暫存檔失敗: %w", err)
		}
		tmpPath := tmpFile.Name()
		_ = tmpFile.Close()
		defer os.Remove(tmpPath)

		oldOut := "--outfile=" + plan.Pass1TempPlaceholder
		oldIn := "--infile=" + plan.Pass1TempPlaceholder
		for i := range cmds {
			for j := range cmds[i] {
				if cmds[i][j] == oldOut {
					cmds[i][j] = "--outfile=" + tmpPath
				} else if cmds[i][j] == oldIn {
					cmds[i][j] = "--infile=" + tmpPath
				}
			}
		}
	}

	for _, c := range cmds {
		if err := ctx.Err(); err != nil {
			return logs, err
		}
		emit("$ " + formatCmd(c))
		if !dryRun {
			if err := runCommandStreaming(ctx, c, emit); err != nil {
				return logs, fmt.Errorf("%s 執行失敗: %w", c[0], err)
			}
		}
	}

	if plan.PostOutPath != "" {
		if err := ctx.Err(); err != nil {
			return logs, err
		}
		emit(fmt.Sprintf("[Go 後處理] %s: %s -> %s", plan.PostMode, plan.PostInPath, plan.PostOutPath))
		if !dryRun {
			n, err := PatchUDPChecksums(ctx, plan.PostInPath, plan.PostOutPath, plan.PostMode, nil)
			if err != nil {
				return logs, err
			}
			emit(fmt.Sprintf("[Go 後處理] 已更新 %d 筆 UDP 封包 Checksum", n))
		}
	}

	if len(plan.ReplayCmd) > 0 {
		if err := ctx.Err(); err != nil {
			return logs, err
		}
		emit("$ " + formatCmd(plan.ReplayCmd))
		if !dryRun {
			if err := runCommandStreaming(ctx, plan.ReplayCmd, emit); err != nil {
				return logs, fmt.Errorf("tcpreplay 執行失敗: %w", err)
			}
		}
	}

	return logs, nil
}

func cloneCmds(in [][]string) [][]string {
	out := make([][]string, len(in))
	for i := range in {
		out[i] = append([]string(nil), in[i]...)
	}
	return out
}

func formatCmd(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		if a != "" && strings.IndexFunc(a, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:=,-", r))
		}) == -1 {
			quoted[i] = a
		} else {
			quoted[i] = strconv.Quote(a)
		}
	}
	return strings.Join(quoted, " ")
}

func newCommand(ctx context.Context, argv []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = cmdWaitDelay
	return cmd
}

func runCommandStreaming(ctx context.Context, argv []string, emit func(string)) error {
	pr, pw := io.Pipe()
	cmd := newCommand(ctx, argv)
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return err
	}

	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		defer pr.Close()
		br := bufio.NewReaderSize(pr, maxStreamLineBytes)
		total := 0
		truncatedNotified := false
		for {
			line, isPrefix, err := br.ReadLine()
			if len(line) > 0 {
				if total < maxStreamAllBytes {
					remaining := maxStreamAllBytes - total
					if len(line) > remaining {
						line = line[:remaining]
					}
					total += len(line)
					text := strings.TrimRight(string(line), "\r\n")
					if isPrefix {
						text += "... [truncated]"
					}
					if text != "" {
						emit(text)
					}
				} else if !truncatedNotified {
					truncatedNotified = true
					emit("[WARN] 子程序輸出超過 4 MiB 上限，後續日誌已略過")
				}
			}
			for isPrefix && err == nil {
				_, isPrefix, err = br.ReadLine()
			}
			if err != nil {
				break
			}
		}
	}()

	waitErr := cmd.Wait()
	_ = pw.Close()
	<-scanDone
	return waitErr
}

// PatchUDPChecksums 以純 Go 標準庫讀寫標準 libpcap，修復分片 UDP 或強制寫入 Zero Checksum。
// 若 overrideFixMap 非 nil，會直接使用該對照表（依 ip.id）而略過 tshark 呼叫（便於單元測試）。
func PatchUDPChecksums(ctx context.Context, srcPath, dstPath, mode string, overrideFixMap map[uint16]uint16) (int, error) {
	if mode != schema.PostFixFragUDP && mode != schema.PostZeroUDPCsum {
		return 0, fmt.Errorf("不支援的後處理模式: %s", mode)
	}
	srcAbs, err := filepath.Abs(srcPath)
	if err != nil {
		return 0, fmt.Errorf("無法解析來源 PCAP 路徑: %w", err)
	}
	dstAbs, err := filepath.Abs(dstPath)
	if err != nil {
		return 0, fmt.Errorf("無法解析輸出 PCAP 路徑: %w", err)
	}
	if srcAbs == dstAbs {
		return 0, errors.New("輸出 PCAP 不可與來源 PCAP 相同")
	}
	srcInfo, err := os.Stat(srcAbs)
	if err != nil {
		return 0, err
	}
	if dstInfo, err := os.Stat(dstAbs); err == nil && os.SameFile(srcInfo, dstInfo) {
		return 0, errors.New("輸出 PCAP 不可與來源 PCAP 指向同一個檔案")
	}

	var flowFixMap map[udpFlowKey]uint16
	if mode == schema.PostFixFragUDP && overrideFixMap == nil {
		flowFixMap, err = collectBadUDPFixes(ctx, srcAbs)
		if err != nil {
			return 0, err
		}
	}

	inFile, err := os.Open(srcAbs)
	if err != nil {
		return 0, err
	}
	defer inFile.Close()
	br := bufio.NewReaderSize(inFile, 64*1024)

	var gh [24]byte
	if _, err := io.ReadFull(br, gh[:]); err != nil {
		return 0, err
	}
	var order binary.ByteOrder
	switch binary.BigEndian.Uint32(gh[0:4]) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		order = binary.BigEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		order = binary.LittleEndian
	case 0x0a0d0d0a:
		return 0, errors.New("偵測到 pcapng 格式，請先執行 editcap -F pcap 轉換為標準 libpcap (.pcap)")
	default:
		return 0, errors.New("僅支援標準 libpcap (.pcap) 格式，請先轉換為 pcap")
	}

	linktype := order.Uint32(gh[20:24])
	if linktype != 1 && linktype != 101 && linktype != 113 {
		return 0, fmt.Errorf("不支援的 libpcap linktype: %d（目前支援 Ethernet=1、Raw IP=101、Linux SLL=113）", linktype)
	}

	if err := os.MkdirAll(filepath.Dir(dstAbs), 0o755); err != nil {
		return 0, fmt.Errorf("建立後處理輸出目錄失敗: %w", err)
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(dstAbs), ".pcap-console-post-*.pcap")
	if err != nil {
		return 0, err
	}
	tmpPath := tmpFile.Name()
	cleanupTemp := true
	defer func() {
		if cleanupTemp {
			_ = os.Remove(tmpPath)
		}
	}()

	bw := bufio.NewWriterSize(tmpFile, 64*1024)
	if _, err := bw.Write(gh[:]); err != nil {
		_ = tmpFile.Close()
		return 0, err
	}

	patched := 0
	var ph [16]byte
	var buf []byte
	for {
		if err := ctx.Err(); err != nil {
			_ = tmpFile.Close()
			return patched, err
		}
		_, err := io.ReadFull(br, ph[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = tmpFile.Close()
			return patched, err
		}
		inclLen := order.Uint32(ph[8:12])
		if inclLen > maxPcapPacketBytes {
			_ = tmpFile.Close()
			return patched, fmt.Errorf("封包長度 %d 超過安全上限 %d bytes（檔案可能已損毀）", inclLen, maxPcapPacketBytes)
		}
		if cap(buf) < int(inclLen) {
			buf = make([]byte, inclLen)
		}
		pkt := buf[:inclLen]
		if _, err := io.ReadFull(br, pkt); err != nil {
			_ = tmpFile.Close()
			return patched, err
		}

		ipStart, ok := findIPv4Offset(linktype, pkt)
		if ok && len(pkt) >= ipStart+20 && (pkt[ipStart]>>4) == 4 {
			ihl := int(pkt[ipStart]&0x0f) * 4
			fragOff := binary.BigEndian.Uint16(pkt[ipStart+6:ipStart+8]) & 0x1fff
			if pkt[ipStart+9] == 17 && fragOff == 0 && ihl >= 20 && len(pkt) >= ipStart+ihl+8 {
				udpStart := ipStart + ihl
				switch mode {
				case schema.PostZeroUDPCsum:
					pkt[udpStart+6], pkt[udpStart+7] = 0, 0
					patched++
				case schema.PostFixFragUDP:
					ipID := binary.BigEndian.Uint16(pkt[ipStart+4 : ipStart+6])
					var csum uint16
					var found bool
					if overrideFixMap != nil {
						csum, found = overrideFixMap[ipID]
					} else {
						var srcIP, dstIP [4]byte
						copy(srcIP[:], pkt[ipStart+12:ipStart+16])
						copy(dstIP[:], pkt[ipStart+16:ipStart+20])
						key := udpFlowKey{
							srcIP:   srcIP,
							dstIP:   dstIP,
							ipID:    ipID,
							srcPort: binary.BigEndian.Uint16(pkt[udpStart : udpStart+2]),
							dstPort: binary.BigEndian.Uint16(pkt[udpStart+2 : udpStart+4]),
						}
						csum, found = flowFixMap[key]
					}
					if found {
						if csum == 0 {
							csum = 0xffff // RFC 768: 計算結果為 0x0000 時應寫入 0xFFFF
						}
						binary.BigEndian.PutUint16(pkt[udpStart+6:udpStart+8], csum)
						patched++
					}
				}
			}
		}

		if _, err := bw.Write(ph[:]); err != nil {
			_ = tmpFile.Close()
			return patched, err
		}
		if _, err := bw.Write(pkt); err != nil {
			_ = tmpFile.Close()
			return patched, err
		}
	}

	if err := bw.Flush(); err != nil {
		_ = tmpFile.Close()
		return patched, err
	}
	if err := tmpFile.Close(); err != nil {
		return patched, err
	}
	if err := os.Rename(tmpPath, dstAbs); err != nil {
		return patched, err
	}
	cleanupTemp = false
	return patched, nil
}

func findIPv4Offset(linktype uint32, pkt []byte) (int, bool) {
	off, _, ok := findIPv4OffsetWithVLAN(linktype, pkt)
	return off, ok
}

func findIPv4OffsetWithVLAN(linktype uint32, pkt []byte) (int, int, bool) {
	switch linktype {
	case 1: // DLT_EN10MB (Ethernet + optional 802.1Q / QinQ / 0x9100)
		if len(pkt) < 14 {
			return 0, 0, false
		}
		off := 12
		vlanDepth := 0
		ethType := binary.BigEndian.Uint16(pkt[off : off+2])
		for (ethType == 0x8100 || ethType == 0x88a8 || ethType == 0x9100) && len(pkt) >= off+6 {
			vlanDepth++
			off += 4
			ethType = binary.BigEndian.Uint16(pkt[off : off+2])
		}
		if ethType != 0x0800 {
			return 0, vlanDepth, false
		}
		return off + 2, vlanDepth, true
	case 101: // DLT_RAW
		if len(pkt) < 20 {
			return 0, 0, false
		}
		return 0, 0, true
	case 113: // DLT_LINUX_SLL
		if len(pkt) < 16 {
			return 0, 0, false
		}
		if binary.BigEndian.Uint16(pkt[14:16]) != 0x0800 {
			return 0, 0, false
		}
		return 16, 0, true
	default:
		return 0, 0, false
	}
}

func collectBadUDPFixes(ctx context.Context, srcAbs string) (map[udpFlowKey]uint16, error) {
	args := []string{
		"tshark", "-o", "udp.check_checksum:TRUE", "-r", "-",
		"-Y", "udp.checksum.status==0", "-Tfields",
		"-e", "ip.src", "-e", "ip.dst", "-e", "ip.id",
		"-e", "udp.srcport", "-e", "udp.dstport", "-e", "udp.checksum_calculated",
	}
	raw, err := runCommandCaptureWithStdin(ctx, args, srcAbs)
	if err != nil {
		return nil, fmt.Errorf("tshark 檢查分片 UDP Checksum 失敗: %w", err)
	}
	fixMap := map[udpFlowKey]uint16{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fixMap, nil
	}
	for _, line := range strings.Split(trimmed, "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) != 6 {
			continue
		}
		srcStr := firstCSV(parts[0])
		dstStr := firstCSV(parts[1])
		idStr := firstCSV(parts[2])
		spStr := firstCSV(parts[3])
		dpStr := firstCSV(parts[4])
		csStr := firstCSV(parts[5])
		if srcStr == "" || dstStr == "" || idStr == "" || spStr == "" || dpStr == "" || csStr == "" {
			continue
		}
		srcAddr, err1 := netip.ParseAddr(srcStr)
		dstAddr, err2 := netip.ParseAddr(dstStr)
		idVal, err3 := strconv.ParseUint(idStr, 0, 16)
		spVal, err4 := strconv.ParseUint(spStr, 0, 16)
		dpVal, err5 := strconv.ParseUint(dpStr, 0, 16)
		csVal, err6 := strconv.ParseUint(csStr, 0, 16)
		if err1 != nil || err2 != nil || !srcAddr.Is4() || !dstAddr.Is4() || err3 != nil || err4 != nil || err5 != nil || err6 != nil {
			continue
		}
		cs := uint16(csVal)
		if cs == 0 {
			cs = 0xffff
		}
		key := udpFlowKey{
			srcIP:   srcAddr.As4(),
			dstIP:   dstAddr.As4(),
			ipID:    uint16(idVal),
			srcPort: uint16(spVal),
			dstPort: uint16(dpVal),
		}
		fixMap[key] = cs
	}
	return fixMap, nil
}

func firstCSV(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, ','); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

func runCommandCapture(ctx context.Context, argv []string) (string, error) {
	return runCommandCaptureWithReader(ctx, argv, nil)
}

func runCommandCaptureWithStdin(ctx context.Context, argv []string, filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return runCommandCaptureWithReader(ctx, argv, f)
}

func runCommandCaptureWithReader(ctx context.Context, argv []string, stdin io.Reader) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	cmd := newCommand(ctx, argv)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if len(msg) > 512 {
			msg = msg[:512] + "..."
		}
		if msg != "" {
			return stdout.String(), fmt.Errorf("%w: %s", err, msg)
		}
		return stdout.String(), err
	}
	return stdout.String(), nil
}

// VerifyPcap 呼叫 capinfos -M 與 tshark 進行封包統計、抽樣與 UDP/TCP Checksum 檢查。
func VerifyPcap(ctx context.Context, req schema.VerifyRequest) (*schema.VerifyResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	pcapAbs, err := filepath.Abs(req.PcapPath)
	if err != nil {
		return nil, fmt.Errorf("無法解析 pcap_path 路徑: %w", err)
	}
	info, err := os.Stat(pcapAbs)
	if err != nil {
		return nil, fmt.Errorf("找不到指定的 PCAP 檔案: %w", err)
	}
	if info.IsDir() {
		return nil, errors.New("pcap_path 指向目錄，請指定有效的 PCAP 檔案")
	}

	count := req.SampleCount
	if count == 0 {
		count = 5
	}

	res := &schema.VerifyResult{
		PcapPath:    pcapAbs,
		SampleLines: []string{},
		BadUDP:      []string{},
		BadTCP:      []string{},
	}

	capOut, err := runCommandCapture(ctx, []string{"capinfos", "-M", pcapAbs})
	if err != nil {
		return nil, fmt.Errorf("capinfos 執行失敗: %w", err)
	}
	res.Capinfos = strings.TrimSpace(capOut)

	sampleOut, err := runCommandCaptureWithStdin(ctx, []string{
		"tshark", "-r", "-", "-c", strconv.Itoa(count),
		"-T", "fields", "-e", "frame.number", "-e", "eth.src", "-e", "eth.dst",
		"-e", "vlan.id", "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport",
	}, pcapAbs)
	if err != nil {
		return nil, fmt.Errorf("tshark 抽樣檢查失敗: %w", err)
	}
	res.SampleLines = splitNonEmpty(sampleOut)

	if req.CheckUDP {
		udpOut, err := runCommandCaptureWithStdin(ctx, []string{
			"tshark", "-o", "udp.check_checksum:TRUE", "-r", "-",
			"-Y", "udp.checksum.status==0", "-Tfields",
			"-e", "frame.number", "-e", "ip.id", "-e", "udp.checksum", "-e", "udp.checksum_calculated",
		}, pcapAbs)
		if err != nil {
			return nil, fmt.Errorf("tshark UDP Checksum 檢查失敗: %w", err)
		}
		res.BadUDP = splitNonEmpty(udpOut)
	}

	if req.CheckTCP {
		tcpOut, err := runCommandCaptureWithStdin(ctx, []string{
			"tshark", "-o", "tcp.check_checksum:TRUE", "-r", "-",
			"-Y", "tcp.checksum.status==0", "-Tfields",
			"-e", "frame.number", "-e", "tcp.checksum", "-e", "tcp.checksum_calculated",
		}, pcapAbs)
		if err != nil {
			return nil, fmt.Errorf("tshark TCP Checksum 檢查失敗: %w", err)
		}
		res.BadTCP = splitNonEmpty(tcpOut)
	}

	return res, nil
}

func splitNonEmpty(s string) []string {
	out := []string{}
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}
