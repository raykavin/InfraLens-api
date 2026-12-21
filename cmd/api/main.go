package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/raykavin/infra-lens/internal/app"
	"github.com/raykavin/infra-lens/internal/config"
	"github.com/raykavin/infra-lens/internal/infra/log"
)

// @title			infra-lens API
// @version		1.0
// @description	Continuous monitoring of Linux servers over SSH. Users sign in with a local username and password (POST /auth/login; the first access, POST /auth/setup, creates the administrator); the browser holds only the HttpOnly session cookie. Every route except sign-in, the first access and logout needs a session and the permission of its profile (401 without a session, 403 without the permission). Mutating requests need the csrf_token cookie echoed in the X-CSRF-Token header.
// @BasePath		/api/v1
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "infra-lens:", err)
		os.Exit(1)
	}
}

func run() error {
	path := flag.String("config", "configs/api.yml", "path to the configuration file")
	flag.Parse()

	cfg, err := config.Load(config.Options{
		Path:     *path,
		Defaults: config.ApplyDefaults,
		Validate: config.ValidateAPI,
	})
	if err != nil {
		return err
	}
	logger, err := log.NewLogger(cfg.Application.LogLevel)
	if err != nil {
		return fmt.Errorf("logger: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a, err := app.New(ctx, cfg, *path, logger)
	if err != nil {
		return err
	}
	logger.WithField("version", cfg.Application.Version).Info("infra-lens starting")
	if err := a.Run(ctx); err != nil {
		return err
	}
	logger.Info("infra-lens stopped")
	return nil
}
