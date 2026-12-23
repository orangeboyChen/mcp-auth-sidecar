package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, log.Default()); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, get func(string) string, input io.Reader, output io.Writer, logger *log.Logger) error {
	if len(args) != 0 {
		if len(args) == 1 && args[0] == "hash-password" {
			return hashPassword(input, output)
		}
		return errors.New("usage: mcp-auth-sidecar [hash-password]")
	}
	cfg, err := loadConfig(get)
	if err != nil {
		return err
	}
	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	db, err := openStore(startup, cfg.database)
	cancel()
	if err != nil {
		return errors.New("database connection or migration failed")
	}
	defer db.pool.Close()
	worker, stopWorker := context.WithCancel(ctx)
	defer stopWorker()
	go maintain(worker, db, logger, time.Minute)
	httpServer := &http.Server{Addr: cfg.listen, Handler: newServer(cfg, db),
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

func hashPassword(input io.Reader, output io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(input, 75))
	password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if err != nil || len(password) < 12 || len(password) > 72 || strings.ContainsAny(password, "\r\n") {
		return errors.New("provide one password of 12 through 72 bytes on standard input")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return errors.New("password hashing failed")
	}
	_, err = fmt.Fprintln(output, string(hash))
	return err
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
