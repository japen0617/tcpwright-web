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
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pcap-console/internal/schema"
)

const (
	maxPcapPacketBytes = 1 << 20 // 1 MiB 單封包上限，防止損毀檔造成 OOM
	maxStreamLineBytes = 16 << 10
	maxStreamAllBytes  = 4 << 20
	maxRunLogLines     = 4000
	cmdWaitDelay       = 3 * time.Second
)

// DerivePath 依既有檔名加上後綴並保留副檔名（委派給 schema.DerivePath 保持規則一致）。
func DerivePath(base, suffix string) string {
	return schema.DerivePath(base, suffix)
}

// ToolAvailability 檢查系統是否已安裝相關封包工具。
func ToolAvailability() map[string]bool {
	tools := []string{"tcpprep", "tcprewrite", "tcpreplay", "tshark", "capinfos"}
	res := make(map[string]bool, len(tools))
	for _, t := range tools {
		_, err := exec.LookPath(t)
		res[t] = err == nil
	}
	return res
}

// Plan 記錄單筆任務拆分後的各階段指令與後處理步驟。
type Plan struct {
	PrePostCmds          [][]string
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
	if !dryRun && plan.Pass1TempPlaceholder != "" {
		baseOut := plan.FinalOutPath
		if plan.PostInPath != "" {
			baseOut = plan.PostInPath
		}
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
	switch linktype {
	case 1: // DLT_EN10MB (Ethernet + optional 802.1Q / QinQ / 0x9100)
		if len(pkt) < 14 {
			return 0, false
		}
		off := 12
		ethType := binary.BigEndian.Uint16(pkt[off : off+2])
		for (ethType == 0x8100 || ethType == 0x88a8 || ethType == 0x9100) && len(pkt) >= off+6 {
			off += 4
			ethType = binary.BigEndian.Uint16(pkt[off : off+2])
		}
		if ethType != 0x0800 {
			return 0, false
		}
		return off + 2, true
	case 101: // DLT_RAW
		if len(pkt) < 20 {
			return 0, false
		}
		return 0, true
	case 113: // DLT_LINUX_SLL
		if len(pkt) < 16 {
			return 0, false
		}
		if binary.BigEndian.Uint16(pkt[14:16]) != 0x0800 {
			return 0, false
		}
		return 16, true
	default:
		return 0, false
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
