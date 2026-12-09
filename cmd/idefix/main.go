// Command idefix is a mock OpenID Connect provider configured by one file.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/codicus-labs/idefix/internal/config"
	"github.com/codicus-labs/idefix/internal/jwt"
	"github.com/codicus-labs/idefix/internal/server"
)

// Set by the release build; see .goreleaser.yaml.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	defPath := "idefix.yaml"
	if v := os.Getenv("IDEFIX_CONFIG"); v != "" {
		defPath = v
	}
	path := flag.String("config", defPath, "path to the config file (env IDEFIX_CONFIG)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("idefix %s (commit %s, %s)\n", version, commit, date)
		return
	}

	if err := run(*path); err != nil {
		slog.Error("idefix failed", "err", err)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	sg, err := jwt.New(cfg.SigningKeyFile)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           server.New(cfg, sg).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()

	slog.Info("idefix listening", "version", version, "addr", cfg.Listen, "issuer", cfg.Issuer,
		"clients", len(cfg.Clients), "users", len(cfg.Users))
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
