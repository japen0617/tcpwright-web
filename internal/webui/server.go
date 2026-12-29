package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"pcap-console/internal/runner"
	"pcap-console/internal/schema"
)

const (
	maxBodyBytes = 2 << 20 // 2 MiB
	maxLogLines  = 2000
)

type httpError struct {
	code int
	msg  string
}

func (e *httpError) Error() string {
	return e.msg
}

// Server 封裝內建 Web 控制台與背景任務狀態管理。
type Server struct {
	baseCtx      context.Context
	viewerHTML   []byte
	allowedHosts map[string]bool

	wg     sync.WaitGroup
	mu     sync.Mutex
	cancel context.CancelFunc
	status schema.TaskStatus
	jobSeq uint64
}

// NewServer 建立 Web UI HTTP Server（預設使用 loopback 主機白名單與背景 context）。
func NewServer(viewerHTML []byte) *Server {
	return NewServerWithContext(context.Background(), viewerHTML, "127.0.0.1:8000")
}

// NewServerWithContext 建立綁定父層生命週期 context 與監聽位址的 Web UI Server。
func NewServerWithContext(baseCtx context.Context, viewerHTML []byte, listenAddr string) *Server {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	allowed := map[string]bool{
		"127.0.0.1": true,
		"localhost": true,
		"::1":       true,
	}
	if h := extractHost(listenAddr); h != "" && h != "0.0.0.0" && h != "::" {
		allowed[h] = true
	}
	return &Server{
		baseCtx:      baseCtx,
		viewerHTML:   bytes.Clone(viewerHTML),
		allowedHosts: allowed,
		status: schema.TaskStatus{
			Logs: []string{},
		},
	}
}

// Shutdown 取消目前執行中的背景任務並等待 goroutine 結束。
func (s *Server) Shutdown() {
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.wg.Wait()
}

// Handler 回傳註冊完成的 http.Handler（含本機 Host/Origin 防護，便於單元測試與正式監聽共用）。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/run", s.handleRun)
	mux.HandleFunc("/api/run-batch", s.handleRunBatch)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/stop", s.handleStop)
	mux.HandleFunc("/api/verify", s.handleVerify)
	return s.guardMiddleware(mux)
}

func (s *Server) guardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := extractHost(r.Host)
		if !s.allowedHosts[host] {
			writeError(w, http.StatusForbidden, "禁止的 Host 標頭（僅允許本機 loopback 存取）")
			return
		}
		if r.Method == http.MethodPost {
			if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeError(w, http.StatusForbidden, "拒絕跨站 POST 請求（Sec-Fetch-Site 驗證失敗）")
				return
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					writeError(w, http.StatusForbidden, "拒絕跨站 POST 請求（Origin 與 Host 不符）")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func extractHost(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	return strings.ToLower(h)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(s.viewerHTML)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"tools":  runner.ToolAvailability(),
	})
}

func (s *Server) handleRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var job schema.JobPayload
	if err := decodeJSON(w, r, &job); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := job.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	dryRun := job.IsDryRun()
	// 無限迴圈重放（loop=0）或明確要求 async 時，自動轉為背景可中斷任務
	runAsync := job.Async || (!dryRun && job.Replay.Enabled && job.Replay.Loop == 0)

	jobID, ctx, err := s.beginTask("single")
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	logFn := func(line string) {
		s.appendLogForJob(jobID, line)
	}

	if runAsync {
		initMsg := fmt.Sprintf("[INFO] 背景任務 %s 已啟動（dry_run=%v），可呼叫 /api/status 追蹤或 /api/stop 中止", jobID, dryRun)
		logFn(initMsg)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			var runErr error
			defer func() {
				if rec := recover(); rec != nil {
					runErr = fmt.Errorf("任務執行發生 panic: %v", rec)
				}
				s.finishTask(jobID, ctx, runErr)
			}()
			_, runErr = runner.RunJob(ctx, job, logFn)
		}()
		writeJSON(w, http.StatusAccepted, schema.RunResponse{
			JobID:   jobID,
			Running: true,
			DryRun:  dryRun,
			Logs:    []string{initMsg},
		})
		return
	}

	var logs []string
	var runErr error
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				runErr = fmt.Errorf("任務執行發生 panic: %v", rec)
			}
			s.finishTask(jobID, ctx, runErr)
		}()
		logs, runErr = runner.RunJob(ctx, job, logFn)
	}()
	if logs == nil {
		logs = []string{}
	}
	if runErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":   runErr.Error(),
			"job_id":  jobID,
			"running": false,
			"dry_run": dryRun,
			"logs":    logs,
		})
		return
	}
	writeJSON(w, http.StatusOK, schema.RunResponse{
		JobID:   jobID,
		Running: false,
		DryRun:  dryRun,
		Logs:    logs,
	})
}

func (s *Server) handleRunBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req schema.BatchPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	batchDryRun := req.IsDryRun()
	runAsync := req.Async
	if !runAsync {
		for _, j := range req.Jobs {
			if j.Async || (!batchDryRun && j.Replay.Enabled && j.Replay.Loop == 0) {
				runAsync = true
				break
			}
		}
	}

	jobID, ctx, err := s.beginTask("batch")
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	logFn := func(line string) {
		s.appendLogForJob(jobID, line)
	}

	execBatch := func(collect bool) ([]string, error) {
		var allLogs []string
		for i, j := range req.Jobs {
			if err := ctx.Err(); err != nil {
				return allLogs, err
			}
			header := fmt.Sprintf("=== Running Batch Job #%d/%d: %s ===", i+1, len(req.Jobs), j.InputPcap)
			logFn(header)
			if collect {
				allLogs = append(allLogs, header)
			}
			logs, runErr := runner.RunJob(ctx, j, logFn)
			if collect {
				allLogs = append(allLogs, logs...)
			}
			if runErr != nil {
				return allLogs, runErr
			}
		}
		return allLogs, nil
	}

	if runAsync {
		initMsg := fmt.Sprintf("[INFO] 批次任務 %s（共 %d 筆，dry_run=%v）已在背景啟動", jobID, len(req.Jobs), batchDryRun)
		logFn(initMsg)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			var runErr error
			defer func() {
				if rec := recover(); rec != nil {
					runErr = fmt.Errorf("批次任務發生 panic: %v", rec)
				}
				s.finishTask(jobID, ctx, runErr)
			}()
			_, runErr = execBatch(false)
		}()
		writeJSON(w, http.StatusAccepted, schema.RunResponse{
			JobID:   jobID,
			Running: true,
			DryRun:  batchDryRun,
			Logs:    []string{initMsg},
		})
		return
	}

	var logs []string
	var runErr error
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				runErr = fmt.Errorf("批次任務發生 panic: %v", rec)
			}
			s.finishTask(jobID, ctx, runErr)
		}()
		logs, runErr = execBatch(true)
	}()
	if logs == nil {
		logs = []string{}
	}
	if runErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":   runErr.Error(),
			"job_id":  jobID,
			"running": false,
			"dry_run": batchDryRun,
			"logs":    logs,
		})
		return
	}
	writeJSON(w, http.StatusOK, schema.RunResponse{
		JobID:   jobID,
		Running: false,
		DryRun:  batchDryRun,
		Logs:    logs,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.mu.Lock()
	snap := s.status
	snap.Logs = append([]string(nil), s.status.Logs...)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.mu.Lock()
	cancel := s.cancel
	running := s.status.Running
	if running && cancel != nil {
		s.status.Canceled = true
		s.appendLogLocked("[WARN] 已收到 /api/stop，正在中止進行中的任務...")
	}
	s.mu.Unlock()

	if !running || cancel == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"stopped": false,
			"message": "目前沒有執行中的背景任務",
		})
		return
	}
	cancel()
	writeJSON(w, http.StatusOK, map[string]any{
		"stopped": true,
		"message": "已送出中止訊號",
	})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req schema.VerifyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := runner.VerifyPcap(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) beginTask(mode string) (string, context.Context, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status.Running {
		return "", nil, errors.New("已有執行中的任務，請先等待完成或呼叫 POST /api/stop 中止")
	}
	s.jobSeq++
	jobID := fmt.Sprintf("job-%d-%d", time.Now().Unix(), s.jobSeq)
	ctx, cancel := context.WithCancel(s.baseCtx)
	s.cancel = cancel
	s.status = schema.TaskStatus{
		Running:   true,
		JobID:     jobID,
		Mode:      mode,
		StartedAt: time.Now().Format(time.RFC3339),
		Logs:      []string{},
	}
	return jobID, ctx, nil
}

func (s *Server) appendLogForJob(jobID, line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status.JobID != jobID {
		return
	}
	s.appendLogLocked(line)
}

func (s *Server) appendLogLocked(line string) {
	if len(s.status.Logs) >= maxLogLines {
		s.status.Logs = s.status.Logs[1:]
	}
	s.status.Logs = append(s.status.Logs, line)
}

func (s *Server) finishTask(jobID string, ctx context.Context, runErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status.JobID != jobID {
		return
	}
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	s.status.Running = false
	s.status.FinishedAt = time.Now().Format(time.RFC3339)
	if runErr != nil {
		if errors.Is(runErr, context.Canceled) || (ctx != nil && errors.Is(ctx.Err(), context.Canceled)) {
			s.status.Canceled = true
		}
		s.status.Error = runErr.Error()
	} else if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		s.status.Canceled = true
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	ct := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || mediaType != "application/json" {
		return &httpError{code: http.StatusUnsupportedMediaType, msg: "Content-Type 必須為 application/json"}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return &httpError{code: http.StatusRequestEntityTooLarge, msg: fmt.Sprintf("請求內容超過 %d bytes 上限", maxBodyBytes)}
		}
		return &httpError{code: http.StatusBadRequest, msg: fmt.Sprintf("JSON 解析失敗: %v", err)}
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return &httpError{code: http.StatusBadRequest, msg: "JSON 內容尾端不可包含額外資料"}
	}
	return nil
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var hErr *httpError
	if errors.As(err, &hErr) {
		writeError(w, hErr.code, hErr.msg)
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"JSON 序列化失敗"}` + "\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(data)
	_, _ = w.Write([]byte{'\n'})
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
