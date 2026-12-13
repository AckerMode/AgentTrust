package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/agenttrust/agenttrust/internal/config"
	"github.com/agenttrust/agenttrust/internal/events"
	"github.com/agenttrust/agenttrust/internal/fetch"
	"github.com/agenttrust/agenttrust/internal/httpapi"
	mcpserver "github.com/agenttrust/agenttrust/internal/mcp"
	"github.com/agenttrust/agenttrust/internal/policy"
	"github.com/agenttrust/agenttrust/internal/rules"
	"github.com/agenttrust/agenttrust/internal/scan"
	"github.com/agenttrust/agenttrust/internal/security"
	"github.com/agenttrust/agenttrust/internal/store"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("configuration error", "err", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: parseLogLevel(cfg.LogLevel),
	}))

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		logger.Error("failed to initialize SQLite store", "err", err)
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()

	// Seed default safe policy profile if none exist yet.
	seedDefaultPolicy(context.Background(), st)

	localToken, err := security.GenerateLocalToken()
	if err != nil {
		logger.Error("failed to generate local instance token", "err", err)
		os.Exit(1)
	}

	reg := rules.DefaultRegistry()
	hub := events.NewHub()
	fetcher := fetch.NewClient(cfg.MaxConcurrentFetches, cfg.MaxFetchesPerOrigin, nil)
	orch := scan.NewOrchestrator(cfg, st, fetcher, reg, hub, logger)
	mcpHandler := mcpserver.NewHandler(cfg, reg, orch)

	apiSrv := httpapi.NewServer(cfg, st, orch, reg, hub, mcpHandler, localToken, logger)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("AgentTrust listening", "addr", cfg.ListenAddr, "env", cfg.Env, "profile", cfg.ProfileVersion)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("HTTP server error", "err", err)
			stop()
		}
	}()

	if cfg.OpenBrowser && cfg.Env != "test" {
		openDefaultBrowser("http://" + cfg.ListenAddr)
	}

	<-ctx.Done()
	logger.Info("shutdown signal received, draining active scans and HTTP server")

	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	orch.Shutdown(shutCtx)
	if err := srv.Shutdown(shutCtx); err != nil {
		logger.Error("HTTP server shutdown error", "err", err)
	}
	logger.Info("AgentTrust stopped cleanly")
}

func seedDefaultPolicy(ctx context.Context, st *store.Store) {
	list, err := st.ListPolicyProfiles(ctx)
	if err != nil || len(list) > 0 {
		return
	}
	def := policy.DefaultProfile()
	b, _ := json.Marshal(def)
	now := time.Now().UTC()
	_ = st.UpsertPolicyProfile(ctx, store.PolicyProfileRow{
		ID: def.ID, Name: def.Name, Version: def.Version, IsDefault: true,
		PolicyJSON: string(b), CreatedAt: now, UpdatedAt: now,
	})
}

func parseLogLevel(lvl string) slog.Level {
	switch lvl {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func openDefaultBrowser(target string) {
	if runtime.GOOS == "windows" {
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", target).Start()
	}
}
