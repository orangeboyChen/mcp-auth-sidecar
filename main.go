package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, ":8080", log.Default()); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, get func(string) string, listenAddr string, logger *log.Logger) error {
	if len(args) != 0 {
		return errors.New("usage: mcp-auth-sidecar")
	}
	cfg, err := loadConfig(get)
	if err != nil {
		return err
	}
	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	db, err := openConfiguredStore(startup, cfg)
	cancel()
	if err != nil {
		return errors.New("database connection or migration failed")
	}
	defer db.close()
	worker, stopWorker := context.WithCancel(ctx)
	defer stopWorker()
	go maintain(worker, db, logger, time.Minute)
	httpServer := &http.Server{Addr: listenAddr, Handler: newServer(cfg, db),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 32 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	result := make(chan error, 1)
	go func() { result <- httpServer.ListenAndServe() }()
	logger.Print("MCP authorization sidecar starting")
	select {
	case err := <-result:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("HTTP server failed")
		}
		return nil
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdown); err != nil {
			_ = httpServer.Close()
			return errors.New("HTTP shutdown timed out")
		}
		return nil
	}
}

func maintain(ctx context.Context, db *store, logger *log.Logger, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := db.cleanup(deadline)
			cancel()
			if err != nil && ctx.Err() == nil {
				logger.Print("Expired OAuth state cleanup failed")
			}
		}
	}
}
