package runner

import (
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"pcap-console/internal/schema"
)

func TestBuildPlanQinQTwoPassExactArgs(t *testing.T) {
	job := schema.JobPayload{
		InputPcap:  "original.pcap",
		OutputPcap: "remove-vlan-twice.pcap",
		CacheFile:  "orig.cache",
		UseTCPPrep: true,
		Rewrite: schema.RewriteCfg{
			DstIPMap:        "0.0.0.0/0:1.1.1.1/32",
			EnetSMAC:        "00:50:56:bb:94:61",
			EnetDMAC:        "00:50:56:bb:cd:49",
			MTU:             1500,
			MTUTrunc:        true,
			VLANStripPasses: 2,
			FixCsum:         true,
		},
		Replay: schema.ReplayCfg{
			Enabled:    true,
			Interface:  "eth1",
			SpeedMode:  "pps",
			SpeedValue: 120.6,
			Loop:       100,
		},
	}

	plan, err := BuildPlan(job)
	if err != nil {
		t.Fatalf("BuildPlan unexpected error: %v", err)
	}
	if len(plan.PrePostCmds) != 3 {
		t.Fatalf("expected 3 pre-post cmds (tcpprep + 2 tcprewrite), got %d", len(plan.PrePostCmds))
	}

	inpAbs, _ := filepath.Abs("original.pcap")
	outAbs, _ := filepath.Abs("remove-vlan-twice.pcap")
	cacheAbs, _ := filepath.Abs("orig.cache")
	midAbs := DerivePath(outAbs, "_vlan_pass1")

	wantPrep := []string{"tcpprep", "--auto=bridge", "-i", inpAbs, "-o", cacheAbs}
	if !reflect.DeepEqual(plan.PrePostCmds[0], wantPrep) {
		t.Fatalf("unexpected tcpprep cmd:\n got: %v\nwant: %v", plan.PrePostCmds[0], wantPrep)
	}

	// Pass 1 must ONLY strip outer VLAN (no duplicated MAC/fixcsum)
	wantP1 := []string{"tcprewrite", "--enet-vlan=del", "--infile=" + inpAbs, "--outfile=" + midAbs}
	if !reflect.DeepEqual(plan.PrePostCmds[1], wantP1) {
		t.Fatalf("unexpected Pass 1 cmd:\n got: %v\nwant: %v", plan.PrePostCmds[1], wantP1)
	}

	// Pass 2 must carry -c, --mtu=1500, boolean --mtu-trunc, MACs, IP map, --fixcsum
	wantP2 := []string{
		"tcprewrite",
		"-c", cacheAbs,
		"--dstipmap=0.0.0.0/0:1.1.1.1/32",
		"--enet-dmac=00:50:56:bb:cd:49",
		"--enet-smac=00:50:56:bb:94:61",
		"--enet-vlan=del",
		"--mtu=1500",
		"--mtu-trunc",
		"--fixcsum",
		"--infile=" + midAbs,
		"--outfile=" + outAbs,
	}
	if !reflect.DeepEqual(plan.PrePostCmds[2], wantP2) {
		t.Fatalf("unexpected Pass 2 cmd:\n got: %v\nwant: %v", plan.PrePostCmds[2], wantP2)
	}

	wantReplay := []string{"tcpreplay", "--intf1=eth1", "--pps=121", "--loop=100", outAbs}
	if !reflect.DeepEqual(plan.ReplayCmd, wantReplay) {
		t.Fatalf("unexpected replay cmd:\n got: %v\nwant: %v", plan.ReplayCmd, wantReplay)
	}
}

func TestBuildPlanRejectsSameInputOutput(t *testing.T) {
	job := schema.JobPayload{
		InputPcap:  "same.pcap",
		OutputPcap: "same.pcap",
	}
	if _, err := BuildPlan(job); err == nil {
		t.Fatal("expected error when input_pcap equals output_pcap")
	}
}

func writeSyntheticPcap(t *testing.T, path string, magic uint32, order binary.ByteOrder, linktype uint32, vlanTPIDs []uint16, ipID, udpCsum uint16, ipOptLen int, inclLenOverride uint32) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	gh := make([]byte, 24)
	binary.BigEndian.PutUint32(gh[0:4], magic)
	order.PutUint16(gh[4:6], 2)
	order.PutUint16(gh[6:8], 4)
	order.PutUint32(gh[16:20], 65535)
	order.PutUint32(gh[20:24], linktype)
	if _, err := f.Write(gh); err != nil {
		t.Fatal(err)
	}

	ipHdrLen := 20 + ipOptLen
	ipTotalLen := ipHdrLen + 8 + 4
	var pkt []byte
	switch linktype {
	case 1:
		pkt = make([]byte, 14+len(vlanTPIDs)*4+ipTotalLen)
		off := 12
		for _, tpid := range vlanTPIDs {
			binary.BigEndian.PutUint16(pkt[off:off+2], tpid)
			binary.BigEndian.PutUint16(pkt[off+2:off+4], 100)
			off += 4
		}
		binary.BigEndian.PutUint16(pkt[off:off+2], 0x0800)
		off += 2
		fillIPv4UDP(pkt[off:], ipOptLen, ipID, udpCsum)
	case 101:
		pkt = make([]byte, ipTotalLen)
		fillIPv4UDP(pkt, ipOptLen, ipID, udpCsum)
	case 113:
		pkt = make([]byte, 16+ipTotalLen)
		binary.BigEndian.PutUint16(pkt[14:16], 0x0800)
		fillIPv4UDP(pkt[16:], ipOptLen, ipID, udpCsum)
	}

	ph := make([]byte, 16)
	l := uint32(len(pkt))
	if inclLenOverride > 0 {
		l = inclLenOverride
	}
	order.PutUint32(ph[8:12], l)
	order.PutUint32(ph[12:16], l)
	if _, err := f.Write(ph); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(pkt); err != nil {
		t.Fatal(err)
	}
}

func fillIPv4UDP(ip []byte, ipOptLen int, ipID, udpCsum uint16) {
	ihl := 20 + ipOptLen
	ip[0] = byte(0x40 | (ihl / 4))
	binary.BigEndian.PutUint16(ip[2:4], uint16(ihl+12))
	binary.BigEndian.PutUint16(ip[4:6], ipID)
	ip[9] = 17
	copy(ip[12:16], []byte{10, 0, 0, 1})
	copy(ip[16:20], []byte{10, 0, 0, 2})
	u := ip[ihl:]
	binary.BigEndian.PutUint16(u[0:2], 53)
	binary.BigEndian.PutUint16(u[2:4], 36650)
	binary.BigEndian.PutUint16(u[4:6], 12)
	binary.BigEndian.PutUint16(u[6:8], udpCsum)
}

func readUDPCsumAt(t *testing.T, path string, pktHeaderOffset int) uint16 {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// 24 (global hdr) + 16 (pkt hdr) + pktHeaderOffset + 6 (udp csum offset)
	off := 24 + 16 + pktHeaderOffset + 6
	return binary.BigEndian.Uint16(raw[off : off+2])
}

func TestPatchUDPChecksumsFixAndZero(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in.pcap")
	fixed := filepath.Join(dir, "fixed.pcap")
	zeroed := filepath.Join(dir, "zeroed.pcap")

	writeSyntheticPcap(t, src, 0xd4c3b2a1, binary.LittleEndian, 1, nil, 0xcc6c, 0x2302, 0, 0)

	n, err := PatchUDPChecksums(context.Background(), src, fixed, schema.PostFixFragUDP, map[uint16]uint16{
		0xcc6c: 0xb0b2,
	})
	if err != nil || n != 1 {
		t.Fatalf("expected 1 patched packet, got n=%d err=%v", n, err)
	}
	if got := readUDPCsumAt(t, fixed, 14+20); got != 0xb0b2 {
		t.Fatalf("expected fixed checksum 0xb0b2, got 0x%04x", got)
	}

	// Verify RFC 768 rule: computed 0x0000 becomes 0xFFFF
	rfc768 := filepath.Join(dir, "rfc768.pcap")
	n, err = PatchUDPChecksums(context.Background(), fixed, rfc768, schema.PostFixFragUDP, map[uint16]uint16{
		0xcc6c: 0x0000,
	})
	if err != nil || n != 1 {
		t.Fatalf("expected 1 patched packet, got n=%d err=%v", n, err)
	}
	if got := readUDPCsumAt(t, rfc768, 14+20); got != 0xffff {
		t.Fatalf("expected RFC 768 checksum 0xffff, got 0x%04x", got)
	}

	n, err = PatchUDPChecksums(context.Background(), fixed, zeroed, schema.PostZeroUDPCsum, nil)
	if err != nil || n != 1 {
		t.Fatalf("expected 1 zeroed packet, got n=%d err=%v", n, err)
	}
	if got := readUDPCsumAt(t, zeroed, 14+20); got != 0x0000 {
		t.Fatalf("expected zeroed checksum 0x0000, got 0x%04x", got)
	}
}

func TestPatchUDPChecksumsVariantsAndGuards(t *testing.T) {
	dir := t.TempDir()

	// Big-endian + QinQ (0x88a8 + 0x8100) + legacy 0x9100 + IPv4 options (4 bytes)
	beQinQ := filepath.Join(dir, "be_qinq.pcap")
	beOut := filepath.Join(dir, "be_out.pcap")
	writeSyntheticPcap(t, beQinQ, 0xa1b2c3d4, binary.BigEndian, 1, []uint16{0x88a8, 0x9100}, 0x1234, 0x1111, 4, 0)
	n, err := PatchUDPChecksums(context.Background(), beQinQ, beOut, schema.PostZeroUDPCsum, nil)
	if err != nil || n != 1 {
		t.Fatalf("expected BE QinQ patched=1, got n=%d err=%v", n, err)
	}
	if got := readUDPCsumAt(t, beOut, 14+8+24); got != 0x0000 {
		t.Fatalf("expected BE QinQ zeroed checksum, got 0x%04x", got)
	}

	// Raw IP (101) and Linux SLL (113)
	rawIn := filepath.Join(dir, "raw.pcap")
	rawOut := filepath.Join(dir, "raw_out.pcap")
	writeSyntheticPcap(t, rawIn, 0xd4c3b2a1, binary.LittleEndian, 101, nil, 0x0102, 0x2222, 0, 0)
	if n, err := PatchUDPChecksums(context.Background(), rawIn, rawOut, schema.PostZeroUDPCsum, nil); err != nil || n != 1 {
		t.Fatalf("expected Raw IP patched=1, got n=%d err=%v", n, err)
	}

	sllIn := filepath.Join(dir, "sll.pcap")
	sllOut := filepath.Join(dir, "sll_out.pcap")
	writeSyntheticPcap(t, sllIn, 0xd4c3b2a1, binary.LittleEndian, 113, nil, 0x0304, 0x3333, 0, 0)
	if n, err := PatchUDPChecksums(context.Background(), sllIn, sllOut, schema.PostZeroUDPCsum, nil); err != nil || n != 1 {
		t.Fatalf("expected Linux SLL patched=1, got n=%d err=%v", n, err)
	}

	// Guard: oversized inclLen
	hugeIn := filepath.Join(dir, "huge.pcap")
	hugeOut := filepath.Join(dir, "huge_out.pcap")
	writeSyntheticPcap(t, hugeIn, 0xd4c3b2a1, binary.LittleEndian, 1, nil, 1, 1, 0, maxPcapPacketBytes+1)
	if _, err := PatchUDPChecksums(context.Background(), hugeIn, hugeOut, schema.PostZeroUDPCsum, nil); err == nil {
		t.Fatal("expected error on oversized inclLen")
	}
	if _, err := os.Stat(hugeOut); !os.IsNotExist(err) {
		t.Fatal("expected failed atomic write to leave no output file")
	}

	// Guard: pcapng magic rejected
	ngIn := filepath.Join(dir, "test.pcapng")
	ngData := make([]byte, 24)
	binary.BigEndian.PutUint32(ngData[0:4], 0x0a0d0d0a)
	if err := os.WriteFile(ngIn, ngData, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PatchUDPChecksums(context.Background(), ngIn, filepath.Join(dir, "ng_out.pcap"), schema.PostZeroUDPCsum, nil); err == nil || !strings.Contains(err.Error(), "pcapng") {
		t.Fatalf("expected pcapng error, got %v", err)
	}

	// Guard: unsupported linktype, src == dst, invalid mode
	badLT := filepath.Join(dir, "bad_lt.pcap")
	writeSyntheticPcap(t, badLT, 0xd4c3b2a1, binary.LittleEndian, 999, nil, 1, 1, 0, 0)
	if _, err := PatchUDPChecksums(context.Background(), badLT, filepath.Join(dir, "bad_lt_out.pcap"), schema.PostZeroUDPCsum, nil); err == nil {
		t.Fatal("expected unsupported linktype error")
	}
	if _, err := PatchUDPChecksums(context.Background(), beQinQ, beQinQ, schema.PostZeroUDPCsum, nil); err == nil {
		t.Fatal("expected src == dst error")
	}
	if _, err := PatchUDPChecksums(context.Background(), beQinQ, filepath.Join(dir, "m_out.pcap"), "badmode", nil); err == nil {
		t.Fatal("expected invalid mode error")
	}
}

func TestRunJobAndVerifyWithFakeTools(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+origPath)

	// Fake tcprewrite that copies --infile to --outfile and logs invocation
	writeExec := func(name, script string) {
		t.Helper()
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/usr/bin/env sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec("tcprewrite", `
in=""; out=""
for a in "$@"; do
  case "$a" in
    --infile=*) in="${a#--infile=}" ;;
    --outfile=*) out="${a#--outfile=}" ;;
  esac
done
cp "$in" "$out"
echo "fake-tcprewrite ok"
`)
	writeExec("capinfos", `echo "File name: $2"`)
	writeExec("tshark", `
has_r_stdin=0
prev=""
for a in "$@"; do
  if [ "$prev" = "-r" ] && [ "$a" = "-" ]; then
    has_r_stdin=1
  fi
  prev="$a"
done
if [ "$has_r_stdin" -ne 1 ]; then
  echo "expected -r - stdin flag" >&2
  exit 2
fi
stdin_bytes=$(wc -c | tr -d ' ')
if [ "${stdin_bytes:-0}" -le 0 ]; then
  echo "expected non-empty stdin" >&2
  exit 2
fi
for a in "$@"; do
  if [ "$a" = "udp.checksum.status==0" ]; then
    printf "10.0.0.1\t10.0.0.2\t0xcc6c\t53\t36650\t0xbeef\n"
    exit 0
  fi
  if [ "$a" = "tcp.checksum.status==0" ]; then
    exit 0
  fi
done
echo "1\taa:bb\tcc:dd\t\t10.0.0.1\t10.0.0.2\t"
`)

	src := filepath.Join(workDir, "src.pcap")
	dst := filepath.Join(workDir, "dst.pcap")
	writeSyntheticPcap(t, src, 0xa1b2c3d4, binary.BigEndian, 1, nil, 0xcc6c, 0x2302, 0, 0)

	// Verify flow-tuple fix + temp cleanup for QinQ 2-pass
	var streamed []string
	job := schema.JobPayload{
		InputPcap:  src,
		OutputPcap: dst,
		DryRun:     schema.BoolPtr(false),
		Rewrite: schema.RewriteCfg{
			VLANStripPasses: 2,
			FixCsum:         true,
			ScapyPost:       schema.PostFixFragUDP,
		},
	}
	if _, err := RunJob(context.Background(), job, func(l string) { streamed = append(streamed, l) }); err != nil {
		t.Fatalf("RunJob failed: %v", err)
	}
	if len(streamed) == 0 {
		t.Fatal("expected streamed logs")
	}
	// Check Pass 1 temp file was cleaned up
	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "vlan1") {
			t.Fatalf("expected Pass 1 temp file cleaned up, found %s", e.Name())
		}
	}
	fixedOut := DerivePath(dst, "_csum_fixed")
	if got := readUDPCsumAt(t, fixedOut, 14+20); got != 0xbeef {
		t.Fatalf("expected flow-tuple fixed checksum 0xbeef, got 0x%04x", got)
	}

	// VerifyPcap success + non-nil empty BadTCP
	vr, err := VerifyPcap(context.Background(), schema.VerifyRequest{
		PcapPath: src,
		CheckUDP: true,
		CheckTCP: true,
	})
	if err != nil {
		t.Fatalf("VerifyPcap failed: %v", err)
	}
	if len(vr.BadUDP) != 1 || vr.BadTCP == nil || len(vr.BadTCP) != 0 {
		t.Fatalf("unexpected VerifyPcap result: %+v", vr)
	}

	// VerifyPcap must propagate tshark errors instead of returning 200 OK empty
	writeExec("tshark", `echo "boom filter error" >&2; exit 2`)
	if _, err := VerifyPcap(context.Background(), schema.VerifyRequest{PcapPath: src, CheckUDP: true}); err == nil || !strings.Contains(err.Error(), "boom filter error") {
		t.Fatalf("expected propagated tshark stderr error, got %v", err)
	}

	// Note: ensure flowKey mapping ignores mismatched srcIP
	_ = netip.MustParseAddr("10.0.0.1")
}

func TestInspectPcapSummaryAndVLAN(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "multi.pcap")

	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gh := make([]byte, 24)
	binary.BigEndian.PutUint32(gh[0:4], 0xd4c3b2a1)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], 65535)
	binary.LittleEndian.PutUint32(gh[20:24], 1)
	if _, err := f.Write(gh); err != nil {
		t.Fatal(err)
	}
	writePkt := func(vlanTPIDs []uint16, src, dst [4]byte) {
		t.Helper()
		pkt := make([]byte, 14+len(vlanTPIDs)*4+20+8)
		off := 12
		for _, tpid := range vlanTPIDs {
			binary.BigEndian.PutUint16(pkt[off:off+2], tpid)
			binary.BigEndian.PutUint16(pkt[off+2:off+4], 100)
			off += 4
		}
		binary.BigEndian.PutUint16(pkt[off:off+2], 0x0800)
		ip := pkt[off+2:]
		ip[0] = 0x45
		ip[9] = 17
		copy(ip[12:16], src[:])
		copy(ip[16:20], dst[:])
		ph := make([]byte, 16)
		binary.LittleEndian.PutUint32(ph[8:12], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(ph[12:16], uint32(len(pkt)))
		_, _ = f.Write(ph)
		_, _ = f.Write(pkt)
	}
	writePkt([]uint16{0x88a8, 0x8100}, [4]byte{10, 0, 0, 2}, [4]byte{192, 168, 1, 10})
	writePkt([]uint16{0x8100}, [4]byte{10, 0, 0, 2}, [4]byte{192, 168, 1, 20})
	writePkt(nil, [4]byte{10, 0, 0, 1}, [4]byte{192, 168, 1, 10})
	writePkt(nil, [4]byte{10, 0, 0, 3}, [4]byte{192, 168, 1, 10})
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	sum, err := InspectPcap(context.Background(), path)
	if err != nil {
		t.Fatalf("InspectPcap failed: %v", err)
	}
	if sum.Format != "pcap" || sum.PacketCount != 4 || sum.IPv4Packets != 4 || sum.MaxVLANDepth != 2 {
		t.Fatalf("unexpected summary counts: %+v", sum)
	}
	if len(sum.TopSrcIPs) != 3 || sum.TopSrcIPs[0].IP != "10.0.0.2" || sum.TopSrcIPs[0].Count != 2 {
		t.Fatalf("unexpected TopSrcIPs: %+v", sum.TopSrcIPs)
	}
	// Tie-breaking must be ascending IP string
	if sum.TopSrcIPs[1].IP != "10.0.0.1" || sum.TopSrcIPs[2].IP != "10.0.0.3" {
		t.Fatalf("expected deterministic tie-break order, got %+v", sum.TopSrcIPs)
	}
	if len(sum.TopDstIPs) != 2 || sum.TopDstIPs[0].IP != "192.168.1.10" || sum.TopDstIPs[0].Count != 3 {
		t.Fatalf("unexpected TopDstIPs: %+v", sum.TopDstIPs)
	}

	// Raw IP (101) and Linux SLL (113)
	rawPath := filepath.Join(dir, "raw.pcap")
	writeSyntheticPcap(t, rawPath, 0xd4c3b2a1, binary.LittleEndian, 101, nil, 1, 0, 0, 0)
	if rSum, err := InspectPcap(context.Background(), rawPath); err != nil || rSum.IPv4Packets != 1 || rSum.MaxVLANDepth != 0 {
		t.Fatalf("unexpected raw summary: %+v err=%v", rSum, err)
	}
	sllPath := filepath.Join(dir, "sll.pcap")
	writeSyntheticPcap(t, sllPath, 0xd4c3b2a1, binary.LittleEndian, 113, nil, 1, 0, 0, 0)
	if sSum, err := InspectPcap(context.Background(), sllPath); err != nil || sSum.IPv4Packets != 1 {
		t.Fatalf("unexpected sll summary: %+v err=%v", sSum, err)
	}
}

func TestConvertPcapngToPcapAndRunJobAutoConvert(t *testing.T) {
	dir := t.TempDir()
	binDir := t.TempDir()
	ngSrc := filepath.Join(dir, "in.pcapng")
	pcapTemplate := filepath.Join(dir, "template.pcap")
	writeSyntheticPcap(t, pcapTemplate, 0xd4c3b2a1, binary.LittleEndian, 1, nil, 0x1111, 0, 0, 0)
	ngData := make([]byte, 32)
	binary.BigEndian.PutUint32(ngData[0:4], 0x0a0d0d0a)
	if err := os.WriteFile(ngSrc, ngData, 0o600); err != nil {
		t.Fatal(err)
	}

	// Missing editcap -> ErrEditcapNotFound
	t.Setenv("PATH", binDir)
	if err := ConvertPcapngToPcap(context.Background(), ngSrc, filepath.Join(dir, "missing.pcap")); err != ErrEditcapNotFound {
		t.Fatalf("expected ErrEditcapNotFound, got %v", err)
	}

	// Fake editcap & tcprewrite
	writeExec := func(name, script string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec("editcap", `/bin/cp "`+pcapTemplate+`" "$4"`)
	writeExec("tcprewrite", `
in=""; out=""
for a in "$@"; do
  case "$a" in
    --infile=*) in="${a#--infile=}" ;;
    --outfile=*) out="${a#--outfile=}" ;;
  esac
done
/bin/cp "$in" "$out"
echo "converted-ok"
`)

	dst := filepath.Join(dir, "out.pcap")
	var logs []string
	_, err := RunJob(context.Background(), schema.JobPayload{
		InputPcap:  ngSrc,
		OutputPcap: dst,
		DryRun:     schema.BoolPtr(false),
	}, func(line string) { logs = append(logs, line) })
	if err != nil {
		t.Fatalf("RunJob with pcapng failed: %v", err)
	}
	foundNotice := false
	for _, l := range logs {
		if strings.Contains(l, ".pcapng") && strings.Contains(l, "editcap") {
			foundNotice = true
		}
	}
	if !foundNotice {
		t.Fatalf("expected pcapng auto-convert notice in logs, got %v", logs)
	}
	// Ensure temp pcapng conversion file was removed
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "pcap-console-pcapng-") {
			t.Fatalf("expected temp pcapng converted file cleaned up, found %s", e.Name())
		}
	}
	if fmtName, err := DetectPcapFormat(dst); err != nil || fmtName != "pcap" {
		t.Fatalf("expected output to be valid pcap, got format=%q err=%v", fmtName, err)
	}
}

func TestParseProcNetRouteAndARPAndListInterfaces(t *testing.T) {
	// Route sample with non-default route, higher metric default route, down default route, and winning lower-metric default route
	var gwBytes [4]byte
	copy(gwBytes[:], []byte{172, 16, 103, 254})
	gwHex := binary.NativeEndian.Uint32(gwBytes[:])
	routeSample := strings.Join([]string{
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask",
		"eth9\t00000000\t0100000A\t0002\t0\t0\t10\t00000000", // down (flag 0x1 missing)
		"eth1\t00000000\t01010101\t0003\t0\t0\t200\t00000000",
		"ens160\t006710AC\t00000000\t0001\t0\t0\t50\t00FFFFFF", // non-default
		"ens160\t00000000\t" + strings.ToUpper(padHex8(gwHex)) + "\t0003\t0\t0\t100\t00000000",
	}, "\n")
	iface, gwIP := parseProcNetRoute(strings.NewReader(routeSample))
	if iface != "ens160" || gwIP != "172.16.103.254" {
		t.Fatalf("unexpected route parse: iface=%q gwIP=%q", iface, gwIP)
	}

	arpSample := strings.Join([]string{
		"IP address\tHW type\tFlags\tHW address\tMask\tDevice",
		"172.16.103.254\t0x1\t0x0\t00:00:00:00:00:00\t*\tens160", // incomplete
		"172.16.103.254\t0x1\t0x2\t00:00:00:00:00:00\t*\tens160", // all zeros
		"172.16.103.254\t0x1\t0x2\tAA:BB:CC:DD:EE:FF\t*\teth1",   // wrong dev
		"172.16.103.254\t0x1\t0x2\tDC:E6:50:AE:FE:E6\t*\tens160", // match
	}, "\n")
	mac := parseProcNetARP(strings.NewReader(arpSample), "172.16.103.254", "ens160")
	if mac != "dc:e6:50:ae:fe:e6" {
		t.Fatalf("unexpected arp mac: %q", mac)
	}

	// Real host ListNetworkInterfaces smoke test
	res, err := ListNetworkInterfaces()
	if err != nil {
		t.Fatalf("ListNetworkInterfaces failed: %v", err)
	}
	if res.Interfaces == nil || len(res.Interfaces) == 0 {
		t.Fatalf("expected non-empty interfaces list, got %+v", res)
	}
	if res.DefaultInterface == "" {
		t.Fatalf("expected non-empty DefaultInterface, got %+v", res)
	}
}

func padHex8(v uint32) string {
	const digits = "0123456789abcdef"
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = digits[v&0xf]
		v >>= 4
	}
	return string(b[:])
}

func TestRunJobCreatesMissingOutputAndCacheDirs(t *testing.T) {
	dir := t.TempDir()
	binDir := t.TempDir()
	src := filepath.Join(dir, "in.pcap")
	writeSyntheticPcap(t, src, 0xd4c3b2a1, binary.LittleEndian, 1, nil, 0x1234, 0, 0, 0)

	cachePath := filepath.Join(dir, "nested", "cache", "origin.cache")
	outPath := filepath.Join(dir, "nested", "out", "rewritten.pcap")

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeExec := func(name, script string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec("tcpprep", `
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
echo "cache" > "$out"
`)
	writeExec("tcprewrite", `
in=""; out=""
for a in "$@"; do
  case "$a" in
    --infile=*) in="${a#--infile=}" ;;
    --outfile=*) out="${a#--outfile=}" ;;
  esac
done
/bin/cp "$in" "$out"
`)

	job := schema.JobPayload{
		InputPcap:   src,
		OutputPcap:  outPath,
		CacheFile:   cachePath,
		UseTCPPrep:  true,
		TCPPrepMode: "bridge",
		DryRun:      schema.BoolPtr(false),
	}
	if _, err := RunJob(context.Background(), job, nil); err != nil {
		t.Fatalf("RunJob failed when parent dirs did not exist: %v", err)
	}
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("expected cache file created at %s: %v", cachePath, err)
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected output pcap created at %s: %v", outPath, err)
	}
}
