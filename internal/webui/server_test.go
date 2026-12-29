package webui

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pcap-console/internal/schema"
)

func newLocalReq(method, target string, body []byte) *http.Request {
	req := httptest.NewRequest(method, "http://127.0.0.1:8000"+target, bytes.NewReader(body))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func TestHealthAndIndex(t *testing.T) {
	srv := NewServer([]byte("<html><body>PCAP Console</body></html>"))
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/health, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}

	// Unknown route -> 404, wrong method -> 405 with Allow
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on /nope, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/health", []byte("{}")))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") == "" {
		t.Fatalf("expected 405 with Allow header, got %d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestLocalhostSecurityGuards(t *testing.T) {
	srv := NewServer([]byte("<html></html>"))
	h := srv.Handler()

	// DNS rebinding Host -> 403
	req := newLocalReq(http.MethodGet, "/api/health", nil)
	req.Host = "evil.example:8000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad Host, got %d", rec.Code)
	}

	// Cross-site Origin -> 403
	req = newLocalReq(http.MethodPost, "/api/stop", []byte("{}"))
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad Origin, got %d", rec.Code)
	}

	// Cross-site Sec-Fetch-Site -> 403
	req = newLocalReq(http.MethodPost, "/api/stop", []byte("{}"))
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site Sec-Fetch-Site, got %d", rec.Code)
	}

	// Missing / wrong Content-Type -> 415
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8000/api/run", bytes.NewReader([]byte("{}")))
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on text/plain, got %d", rec.Code)
	}

	// Unknown JSON field (e.g. typo dryRun) -> 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/run", []byte(`{"input_pcap":"a.pcap","output_pcap":"b.pcap","dryRun":true}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown field, got %d: %s", rec.Code, rec.Body.String())
	}

	// Trailing garbage token -> 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/verify", []byte(`{"pcap_path":"a.pcap"}{}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing token, got %d", rec.Code)
	}

	// Oversized body -> 413
	huge := append([]byte(`{"input_pcap":"`), bytes.Repeat([]byte("a"), maxBodyBytes+64)...)
	huge = append(huge, []byte(`"}`)...)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/run", huge))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized body, got %d", rec.Code)
	}
}

func TestRunAndBatchDryRunDefaultsAndConflict(t *testing.T) {
	srv := NewServer([]byte("<html></html>"))
	h := srv.Handler()

	// Omitted dry_run MUST default to true
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/run", []byte(`{"input_pcap":"origin.pcap","output_pcap":"rewritten.pcap","rewrite":{"dstipmap":"0.0.0.0/0:1.1.1.1/32","vlan_strip_passes":2,"fixcsum":true}}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/run dry_run, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp schema.RunResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.DryRun {
		t.Fatal("expected omitted dry_run to return dry_run=true")
	}
	if len(resp.Logs) < 2 {
		t.Fatalf("expected at least 2 command logs for QinQ dry-run, got %d", len(resp.Logs))
	}

	// Batch dry-run
	batch := schema.BatchPayload{
		DryRun: schema.BoolPtr(true),
		Jobs: []schema.JobPayload{
			{InputPcap: "origin.pcap", OutputPcap: "rewritten.pcap"},
			{InputPcap: "origin2.pcap", OutputPcap: "rewritten2.pcap"},
		},
	}
	bBody, _ := json.Marshal(batch)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/run-batch", bBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/run-batch dry_run, got %d: %s", rec.Code, rec.Body.String())
	}

	// Batch conflict (outer false, inner true) -> 400
	conflict := `{"dry_run":false,"jobs":[{"input_pcap":"a.pcap","output_pcap":"b.pcap","dry_run":true}]}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/run-batch", []byte(conflict)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on batch dry_run conflict, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify validation failure -> 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/verify", []byte(`{"pcap_path":""}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty verify path, got %d", rec.Code)
	}

	// Status & Stop when idle
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/status, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/stop", []byte("{}")))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"stopped":false`) {
		t.Fatalf("expected stopped:false when idle, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestAsyncRunAndStopLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := NewServerWithContext(ctx, []byte("<html></html>"), "127.0.0.1:8000")
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/run", []byte(`{"input_pcap":"a.pcap","output_pcap":"b.pcap","dry_run":true,"async":true}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on async /api/run, got %d: %s", rec.Code, rec.Body.String())
	}
	srv.Shutdown()

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "/api/status", nil))
	var st schema.TaskStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Running {
		t.Fatal("expected async dry-run to finish after Shutdown()")
	}
	if len(st.Logs) == 0 {
		t.Fatal("expected async task to record initial and command logs")
	}

	// Verify 409 Conflict guard when task slot is held
	jobID, taskCtx, err := srv.beginTask("single")
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/run", []byte(`{"input_pcap":"a.pcap","output_pcap":"b.pcap"}`)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when busy, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/stop", []byte("{}")))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"stopped":true`) {
		t.Fatalf("expected stopped:true, got %d: %s", rec.Code, rec.Body.String())
	}
	select {
	case <-taskCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("expected taskCtx to be canceled by /api/stop")
	}
	srv.finishTask(jobID, taskCtx, nil, "")
}

func makeTestPcapBytes(src, dst [4]byte, vlan bool) []byte {
	var buf bytes.Buffer
	gh := make([]byte, 24)
	binary.BigEndian.PutUint32(gh[0:4], 0xd4c3b2a1)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], 65535)
	binary.LittleEndian.PutUint32(gh[20:24], 1)
	buf.Write(gh)

	vlanLen := 0
	if vlan {
		vlanLen = 4
	}
	pkt := make([]byte, 14+vlanLen+28)
	off := 12
	if vlan {
		binary.BigEndian.PutUint16(pkt[off:off+2], 0x8100)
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
	buf.Write(ph)
	buf.Write(pkt)
	return buf.Bytes()
}

func newMultipartUploadReq(filename string, data []byte) *http.Request {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		panic(err)
	}
	_, _ = fw.Write(data)
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8000/api/upload", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func TestUploadPcapAndSummary(t *testing.T) {
	uploadDir := t.TempDir()
	srv := NewServer([]byte("<html></html>"))
	srv.ConfigureUploads(uploadDir, 10<<20)
	h := srv.Handler()

	pcapBytes := makeTestPcapBytes([4]byte{10, 1, 2, 3}, [4]byte{192, 168, 9, 9}, true)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newMultipartUploadReq("../../evil name!.pcap", pcapBytes))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on upload, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp schema.UploadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.ConvertedFromPcapng {
		t.Fatal("expected pcap not converted")
	}
	if !strings.HasPrefix(resp.SavedPath, uploadDir) || strings.Contains(filepath.Base(resp.SavedPath), "..") {
		t.Fatalf("unexpected saved_path: %q", resp.SavedPath)
	}
	if resp.SuggestedOutputPath == resp.SavedPath || !strings.Contains(resp.SuggestedOutputPath, "_rewritten") {
		t.Fatalf("unexpected suggested_output_path: %q", resp.SuggestedOutputPath)
	}
	if resp.Summary == nil || resp.Summary.PacketCount != 1 || resp.Summary.MaxVLANDepth != 1 {
		t.Fatalf("unexpected summary: %+v", resp.Summary)
	}
	if len(resp.Summary.TopSrcIPs) != 1 || resp.Summary.TopSrcIPs[0].IP != "10.1.2.3" {
		t.Fatalf("unexpected TopSrcIPs: %+v", resp.Summary.TopSrcIPs)
	}
	if _, err := os.Stat(resp.SavedPath); err != nil {
		t.Fatalf("expected uploaded file on disk: %v", err)
	}
}

func TestUploadPcapngAutoConvertAndFallback(t *testing.T) {
	uploadDir := t.TempDir()
	binDir := t.TempDir()
	pcapBytes := makeTestPcapBytes([4]byte{10, 0, 0, 5}, [4]byte{1, 1, 1, 1}, false)
	pcapTpl := filepath.Join(t.TempDir(), "tpl.pcap")
	if err := os.WriteFile(pcapTpl, pcapBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	ngBytes := make([]byte, 32)
	binary.BigEndian.PutUint32(ngBytes[0:4], 0x0a0d0d0a)

	srv := NewServer([]byte("<html></html>"))
	srv.ConfigureUploads(uploadDir, 10<<20)
	h := srv.Handler()

	// Fallback when editcap is missing
	t.Setenv("PATH", binDir)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newMultipartUploadReq("cap.pcapng", ngBytes))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 fallback without editcap, got %d: %s", rec.Code, rec.Body.String())
	}
	var fbResp schema.UploadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &fbResp); err != nil {
		t.Fatal(err)
	}
	if fbResp.ConvertedFromPcapng || fbResp.Warning == "" || !strings.HasSuffix(fbResp.SavedPath, ".pcapng") {
		t.Fatalf("unexpected fallback response: %+v", fbResp)
	}

	// Auto-convert when editcap exists
	fakeEditcap := filepath.Join(binDir, "editcap")
	if err := os.WriteFile(fakeEditcap, []byte("#!/bin/sh\n/bin/cp \""+pcapTpl+"\" \"$4\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newMultipartUploadReq("cap.pcapng", ngBytes))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with editcap convert, got %d: %s", rec.Code, rec.Body.String())
	}
	var convResp schema.UploadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &convResp); err != nil {
		t.Fatal(err)
	}
	if !convResp.ConvertedFromPcapng || !strings.HasSuffix(convResp.SavedPath, ".pcap") {
		t.Fatalf("unexpected convert response: %+v", convResp)
	}
	if convResp.Summary == nil || len(convResp.Summary.TopDstIPs) != 1 || convResp.Summary.TopDstIPs[0].IP != "1.1.1.1" {
		t.Fatalf("unexpected converted summary: %+v", convResp.Summary)
	}
}

func TestUploadValidationAndLimits(t *testing.T) {
	uploadDir := t.TempDir()
	srv := NewServer([]byte("<html></html>"))
	srv.ConfigureUploads(uploadDir, 128) // tiny limit for test
	h := srv.Handler()

	// Wrong Content-Type -> 415
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/upload", []byte("{}")))
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", rec.Code)
	}

	// Invalid extension -> 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newMultipartUploadReq("notes.txt", bytes.Repeat([]byte("a"), 32)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on .txt, got %d", rec.Code)
	}

	// Invalid magic -> 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newMultipartUploadReq("fake.pcap", bytes.Repeat([]byte("Z"), 40)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad magic, got %d", rec.Code)
	}

	// Oversized file -> 413
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newMultipartUploadReq("big.pcap", bytes.Repeat([]byte("B"), 512)))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized upload, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestInspectAndDownloadSecurity(t *testing.T) {
	uploadDir := t.TempDir()
	srv := NewServer([]byte("<html></html>"))
	srv.ConfigureUploads(uploadDir, 10<<20)
	h := srv.Handler()

	pcapPath := filepath.Join(uploadDir, "ok.pcap")
	pcapBytes := makeTestPcapBytes([4]byte{10, 2, 2, 2}, [4]byte{8, 8, 8, 8}, false)
	if err := os.WriteFile(pcapPath, pcapBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// /api/inspect success
	body, _ := json.Marshal(schema.InspectRequest{PcapPath: pcapPath})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/inspect", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/inspect, got %d: %s", rec.Code, rec.Body.String())
	}
	var sum schema.PcapSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if sum.PacketCount != 1 || sum.TopDstIPs[0].IP != "8.8.8.8" {
		t.Fatalf("unexpected inspect summary: %+v", sum)
	}

	// /api/inspect validation error -> 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/inspect", []byte(`{"pcap_path":""}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty inspect path, got %d", rec.Code)
	}

	// /api/download allowed for file in uploadDir
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "/api/download?path="+pcapPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/download, got %d: %s", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, "ok.pcap") {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}
	gotBytes, _ := io.ReadAll(rec.Result().Body)
	if !bytes.Equal(gotBytes, pcapBytes) {
		t.Fatal("downloaded bytes do not match uploaded file")
	}

	// /api/download blocks /etc/passwd -> 403
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "/api/download?path=/etc/passwd", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on /etc/passwd download, got %d", rec.Code)
	}

	// /api/download blocks traversal outside uploadDir -> 403
	otherFile := filepath.Join(t.TempDir(), "outside.pcap")
	_ = os.WriteFile(otherFile, pcapBytes, 0o600)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "/api/download?path="+otherFile, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on outside file download, got %d", rec.Code)
	}

	// /api/download blocks cross-site Sec-Fetch-Site -> 403
	req := newLocalReq(http.MethodGet, "/api/download?path="+pcapPath, nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site download, got %d", rec.Code)
	}
}

func TestRunReturnsFinalOutputPathAndAllowsDownload(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	uploadDir := t.TempDir()
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	fakeRW := filepath.Join(binDir, "tcprewrite")
	script := `#!/bin/sh
in=""; out=""
for a in "$@"; do
  case "$a" in
    --infile=*) in="${a#--infile=}" ;;
    --outfile=*) out="${a#--outfile=}" ;;
  esac
done
cp "$in" "$out"
echo "ok"
`
	if err := os.WriteFile(fakeRW, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	src := filepath.Join(workDir, "src.pcap")
	dst := filepath.Join(workDir, "out.pcap")
	pcapBytes := makeTestPcapBytes([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, false)
	if err := os.WriteFile(src, pcapBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := NewServer([]byte("<html></html>"))
	srv.ConfigureUploads(uploadDir, 10<<20)
	h := srv.Handler()

	jobBody, _ := json.Marshal(schema.JobPayload{
		InputPcap:  src,
		OutputPcap: dst,
		DryRun:     schema.BoolPtr(false),
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/run", jobBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on live run, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp schema.RunResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.FinalOutputPath != dst {
		t.Fatalf("expected final_output_path=%q, got %q", dst, resp.FinalOutputPath)
	}

	// Generated output outside uploadDir MUST be downloadable
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "/api/download?path="+resp.FinalOutputPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 downloading generated output, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestInterfacesEndpoint(t *testing.T) {
	srv := NewServer([]byte("<html></html>"))
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "/api/interfaces", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/interfaces, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}
	var resp schema.InterfacesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Interfaces == nil {
		t.Fatal("expected non-nil interfaces slice")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodPost, "/api/interfaces", []byte("{}")))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") == "" {
		t.Fatalf("expected 405 with Allow on POST /api/interfaces, got %d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
}
