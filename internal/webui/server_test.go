package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	srv.finishTask(jobID, taskCtx, nil)
}
