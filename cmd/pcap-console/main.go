package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	pcapconsole "pcap-console"
	"pcap-console/internal/runner"
	"pcap-console/internal/schema"
	"pcap-console/internal/webui"
)

var version = "dev"

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("JSON 內容尾端不可包含額外資料")
	}
	return nil
}

func main() {
	fs := flag.NewFlagSet("pcap-console", flag.ContinueOnError)
	webMode := fs.Bool("web", false, "啟動內建 Web 控制台伺服器")
	addr := fs.String("addr", "127.0.0.1:8000", "Web 控制台監聽位址")
	uploadDir := fs.String("upload-dir", "./upload", "Web 模式上傳 PCAP 存放目錄")
	maxUploadMB := fs.Int("max-upload-mb", 200, "Web 模式單檔上傳上限（MiB）")
	cfgPath := fs.String("config", "", "CLI 模式：指定單筆 job.json 路徑")
	batchPath := fs.String("batch", "", "CLI 模式：指定多筆 batch_jobs.json 路徑")
	dryRun := fs.Bool("dry-run", true, "CLI 模式是否僅預覽指令（預設 true）")
	showVersion := fs.Bool("version", false, "顯示版本資訊並離開")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	if *showVersion {
		fmt.Printf("pcap-console %s\n", version)
		return
	}
	if fs.NArg() > 0 {
		log.Fatalf("偵測到未預期的額外參數: %v", fs.Args())
	}
	if *cfgPath != "" && *batchPath != "" {
		log.Fatal("-config 與 -batch 不可同時指定")
	}
	if *webMode && (*cfgPath != "" || *batchPath != "") {
		log.Fatal("-web 不可與 -config 或 -batch 同時指定")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *cfgPath != "" {
		raw, err := os.ReadFile(*cfgPath)
		if err != nil {
			log.Fatalf("讀取設定檔失敗: %v", err)
		}
		var job schema.JobPayload
		if err := decodeStrictJSON(raw, &job); err != nil {
			log.Fatalf("解析 job.json 失敗: %v", err)
		}
		job.DryRun = schema.BoolPtr(*dryRun)
		if _, err := runner.RunJob(ctx, job, func(line string) { fmt.Println(line) }); err != nil {
			log.Fatal(err)
		}
		return
	}

	if *batchPath != "" {
		raw, err := os.ReadFile(*batchPath)
		if err != nil {
			log.Fatalf("讀取批次檔失敗: %v", err)
		}
		var jobs []schema.JobPayload
		if err := decodeStrictJSON(raw, &jobs); err != nil {
			log.Fatalf("解析 batch_jobs.json 失敗: %v", err)
		}
		if len(jobs) == 0 {
			log.Fatal("batch_jobs.json 不可為空")
		}
		// 執行前先預檢全部任務，避免跑一半才發現後續設定錯誤
		for i := range jobs {
			jobs[i].DryRun = schema.BoolPtr(*dryRun)
			if err := jobs[i].Validate(); err != nil {
				log.Fatalf("第 %d 筆任務設定無效: %v", i+1, err)
			}
		}
		for i, job := range jobs {
			fmt.Printf("=== Running Batch Job #%d/%d: %q ===\n", i+1, len(jobs), job.InputPcap)
			if _, err := runner.RunJob(ctx, job, func(line string) { fmt.Println(line) }); err != nil {
				log.Fatal(err)
			}
		}
		return
	}

	if *maxUploadMB <= 0 {
		log.Fatal("-max-upload-mb 必須大於 0")
	}

	// 未帶 -config / -batch 時預設或指定 -web 啟動 Web 控制台
	srv := webui.NewServerWithContext(ctx, pcapconsole.EmbeddedWebUIHTML, *addr)
	srv.ConfigureUploads(*uploadDir, int64(*maxUploadMB)<<20)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		srv.Shutdown()
	}()

	log.Printf("PCAP Rewrite & Replay Console (Go) 啟動於 http://%s\n", *addr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
