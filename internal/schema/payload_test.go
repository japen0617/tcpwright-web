package schema

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDryRunDefaultsTrue(t *testing.T) {
	job := JobPayload{
		InputPcap:  "in.pcap",
		OutputPcap: "out.pcap",
	}
	if !job.IsDryRun() {
		t.Fatal("expected omitted JobPayload.DryRun to default true")
	}
	if err := job.Validate(); err != nil {
		t.Fatalf("unexpected validate error: %v", err)
	}
	if job.DryRun == nil || !*job.DryRun {
		t.Fatal("expected Normalize to set DryRun=true when nil")
	}

	batch := BatchPayload{Jobs: []JobPayload{{InputPcap: "a.pcap", OutputPcap: "b.pcap"}}}
	if !batch.IsDryRun() {
		t.Fatal("expected omitted BatchPayload.DryRun to default true")
	}
	if err := batch.Validate(); err != nil {
		t.Fatalf("unexpected batch validate error: %v", err)
	}
	if batch.Jobs[0].DryRun == nil || !*batch.Jobs[0].DryRun {
		t.Fatal("expected batch validate to propagate dry_run=true to job")
	}
}

func TestDerivePathEdgeCases(t *testing.T) {
	cases := []struct {
		base, suffix, want string
	}{
		{"out.pcap", "_vlan_pass1", "out_vlan_pass1.pcap"},
		{"dir.v1/out", "_vlan_pass1", "dir.v1/out_vlan_pass1.pcap"},
		{"/tmp/.pcap", "_vlan_pass1", "/tmp/.pcap_vlan_pass1.pcap"},
		{"dir.v1/cap.pcap", "_csum_fixed", "dir.v1/cap_csum_fixed.pcap"},
	}
	for _, tc := range cases {
		if got := DerivePath(tc.base, tc.suffix); got != tc.want {
			t.Errorf("DerivePath(%q, %q) = %q, want %q", tc.base, tc.suffix, got, tc.want)
		}
	}
}

func TestJobPayloadValidationRejections(t *testing.T) {
	dir := t.TempDir()
	orig := filepath.Join(dir, "orig.pcap")
	if err := os.WriteFile(orig, []byte("pcap"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "sym.pcap")
	if err := os.Symlink(orig, sym); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(dir, "hard.pcap")
	if err := os.Link(orig, hard); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		job  JobPayload
	}{
		{"empty input", JobPayload{OutputPcap: "out.pcap"}},
		{"empty output", JobPayload{InputPcap: "in.pcap"}},
		{"control char path", JobPayload{InputPcap: "in\npcap", OutputPcap: "out.pcap"}},
		{"same file", JobPayload{InputPcap: "a.pcap", OutputPcap: "./a.pcap"}},
		{"symlink collision", JobPayload{InputPcap: orig, OutputPcap: sym}},
		{"hardlink collision", JobPayload{InputPcap: orig, OutputPcap: hard}},
		{"cache collides input", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", UseTCPPrep: true, CacheFile: "a.pcap"}},
		{"cache missing", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", UseTCPPrep: true}},
		{"derived post collides input", JobPayload{InputPcap: "out_csum_fixed.pcap", OutputPcap: "out.pcap", Rewrite: RewriteCfg{ScapyPost: PostFixFragUDP}}},
		{"negative loop", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Replay: ReplayCfg{Loop: -1}}},
		{"invalid tcpprep mode", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", TCPPrepMode: "bad"}},
		{"invalid dlt", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Rewrite: RewriteCfg{DLT: "invalid"}}},
		{"pnat with dstipmap", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Rewrite: RewriteCfg{PNAT: "1.1.1.1/32:2.2.2.2/32", DstIPMap: "0.0.0.0/0:3.3.3.3/32"}}},
		{"mtu out of range", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Rewrite: RewriteCfg{MTU: 70000}}},
		{"vlan passes negative", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Rewrite: RewriteCfg{VLANStripPasses: -1}}},
		{"vlan passes > 2", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Rewrite: RewriteCfg{VLANStripPasses: 3}}},
		{"invalid post mode", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Rewrite: RewriteCfg{ScapyPost: "unknown"}}},
		{"replay missing interface", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Replay: ReplayCfg{Enabled: true}}},
		{"invalid speed mode", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Replay: ReplayCfg{Enabled: true, Interface: "eth0", SpeedMode: "warp"}}},
		{"pps zero", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Replay: ReplayCfg{Enabled: true, Interface: "eth0", SpeedMode: "pps", SpeedValue: 0.5}}},
		{"mbps NaN", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Replay: ReplayCfg{Enabled: true, Interface: "eth0", SpeedMode: "mbps", SpeedValue: math.NaN()}}},
		{"multiplier Inf", JobPayload{InputPcap: "a.pcap", OutputPcap: "b.pcap", Replay: ReplayCfg{Enabled: true, Interface: "eth0", SpeedMode: "multiplier", SpeedValue: math.Inf(1)}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.job.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestLegacyVLANDelAndBatchConflict(t *testing.T) {
	job := JobPayload{
		InputPcap:  "in.pcap",
		OutputPcap: "out.pcap",
		Rewrite:    RewriteCfg{VLANDel: true},
	}
	if err := job.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if job.Rewrite.VLANStripPasses != 1 {
		t.Fatalf("expected legacy vlan_del=true to normalize passes=1, got %d", job.Rewrite.VLANStripPasses)
	}

	batchEmpty := BatchPayload{}
	if err := batchEmpty.Validate(); err == nil {
		t.Fatal("expected error on empty batch")
	}

	tooMany := BatchPayload{Jobs: make([]JobPayload, MaxBatchItems+1)}
	if err := tooMany.Validate(); err == nil || !strings.Contains(err.Error(), "100") {
		t.Fatalf("expected max batch error, got %v", err)
	}

	conflict := BatchPayload{
		DryRun: BoolPtr(false),
		Jobs: []JobPayload{
			{InputPcap: "a.pcap", OutputPcap: "b.pcap", DryRun: BoolPtr(true)},
		},
	}
	if err := conflict.Validate(); err == nil || !strings.Contains(err.Error(), "衝突") {
		t.Fatalf("expected dry_run conflict error, got %v", err)
	}
}

func TestVerifyRequestValidate(t *testing.T) {
	if err := (&VerifyRequest{PcapPath: " "}).Validate(); err == nil {
		t.Fatal("expected error for empty pcap_path")
	}
	if err := (&VerifyRequest{PcapPath: "a.pcap\x00"}).Validate(); err == nil {
		t.Fatal("expected error for control char in pcap_path")
	}
	if err := (&VerifyRequest{PcapPath: "a.pcap", SampleCount: 51}).Validate(); err == nil {
		t.Fatal("expected error for sample_count > 50")
	}
	if err := (&VerifyRequest{PcapPath: "a.pcap", SampleCount: -1}).Validate(); err == nil {
		t.Fatal("expected error for negative sample_count")
	}
	if err := (&VerifyRequest{PcapPath: " a.pcap ", SampleCount: 5}).Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
