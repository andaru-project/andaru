// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/netplane/api"
	"github.com/andaru-project/andaru/internal/netplane/config"
	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/driver/andaru"
	"github.com/andaru-project/andaru/internal/netplane/driver/openwrt"
	"github.com/andaru-project/andaru/internal/netplane/driver/opnsense"
	"github.com/andaru-project/andaru/internal/netplane/driver/pfsense"
	"github.com/andaru-project/andaru/internal/netplane/driver/rtlplayground"
	"github.com/andaru-project/andaru/internal/netplane/driver/snmp"
	"github.com/andaru-project/andaru/internal/netplane/driver/unifi"
	"github.com/andaru-project/andaru/internal/netplane/events"
	"github.com/andaru-project/andaru/internal/netplane/poller"
	"github.com/andaru-project/andaru/internal/netplane/store"
)

// Version is set at build time via -ldflags.
var Version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Println("netplane", Version)
	case "serve", "backup", "restore":
		run := map[string]func([]string) error{"serve": runServe, "backup": runBackup, "restore": runRestore}[os.Args[1]]
		if err := run(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "netplane %s: %v\n", os.Args[1], err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: netplane <serve|backup|restore|version> [flags]")
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to netplane YAML configuration file")
	listen := fs.String("listen", "", "Override HTTP listen address (default 127.0.0.1:8099 without token, :8099 with token)")
	dbPath := fs.String("db", "", "Override SQLite database path")
	haOptions := fs.String("ha-options", "", "Home Assistant add-on options.json to export as environment (api_token, secrets)")
	allowUnauth := fs.Bool("allow-unauthenticated", false, "Allow serving the API without a token on non-loopback addresses")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if *haOptions != "" {
		if err := config.ApplyHAOptions(*haOptions); err != nil {
			return err
		}
	}

	var cfg *config.Config
	var err error
	if *cfgPath != "" {
		cfg, err = config.LoadFile(*cfgPath)
		if err != nil {
			return err
		}
	} else {
		token := os.Getenv(config.TokenEnv)
		defaultListen := "127.0.0.1:8099"
		if token != "" {
			defaultListen = ":8099"
		}
		cfg = &config.Config{
			Server: config.ServerConfig{
				Listen:            defaultListen,
				DBPath:            "netplane.db",
				TrustIngressProxy: *haOptions != "",
				ResolvedAPIToken:  token,
			},
			Retention: 24 * time.Hour,
		}
	}
	if *listen != "" {
		cfg.Server.Listen = *listen
	}
	if *dbPath != "" {
		cfg.Server.DBPath = *dbPath
	}
	// The add-on left without a token, its default, serves Home Assistant's ingress proxy alone, so any listen is safe.
	ingressOnly := ingressOnlyMode(cfg.Server.ResolvedAPIToken, *haOptions, *allowUnauth)
	if ingressOnly && !cfg.Server.TrustIngressProxy {
		logger.Warn("no API token and the ingress proxy is not trusted: the API answers no one")
	}
	if cfg.Server.ResolvedAPIToken == "" && !*allowUnauth && !ingressOnly && !isLoopbackListen(cfg.Server.Listen) {
		return fmt.Errorf("refusing to serve unauthenticated API on non-loopback address %q (set %s, bind loopback, or pass -allow-unauthenticated)", cfg.Server.Listen, config.TokenEnv)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.Server.DBPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	st.SetRetention(cfg.Retention)

	if *cfgPath != "" {
		if err := pruneTargets(ctx, st, cfg.Targets); err != nil {
			return fmt.Errorf("prune stale targets: %w", err)
		}
		for _, t := range cfg.Targets {
			if !t.Enabled {
				continue // disabled targets keep no stored state
			}
			if err := st.UpsertTarget(ctx, t); err != nil {
				return fmt.Errorf("persist target %s: %w", t.ID, err)
			}
		}
	}

	reg := driver.NewRegistry()
	registerDrivers(reg)

	bus := events.NewBus()
	sched := poller.New(reg, st, bus, logger)

	var polls sync.WaitGroup // those that reads started
	srv := api.New(api.Options{
		Version:             Version,
		Store:               st,
		Registry:            reg,
		Poller:              sched,
		Bus:                 bus,
		Targets:             cfg.Targets,
		APIToken:            cfg.Server.ResolvedAPIToken,
		TrustIngressProxy:   cfg.Server.TrustIngressProxy,
		IngressOnly:         ingressOnly,
		TrustedIngressCIDRs: cfg.Server.TrustedIngressCIDRs,
		AllowedHosts:        cfg.Server.AllowedHosts,
		TrustedOrigins:      cfg.Server.TrustedOrigins,
		WebFS:               embeddedWebFS(),
		Logger:              logger,
		// Nothing else polls the devices: while nobody reads them, they are left alone.
		OnRead: func() {
			if ctx.Err() == nil {
				polls.Go(func() { sched.PollDue(ctx, cfg.Targets) })
			}
		},
	})

	httpSrv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// Request contexts end on SIGTERM so open SSE streams don't stall Shutdown for its full timeout.
		BaseContext: func(net.Listener) context.Context { return ctx },
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("netplane server listening", "addr", cfg.Server.Listen, "version", Version, "targets", len(cfg.Targets), "drivers", reg.Kinds())
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down netplane")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		polls.Wait()
		return nil
	case err := <-errCh:
		stop()
		polls.Wait()
		return err
	}
}

// pruneTargets drops what is stored of every target that is gone, disabled, or has another address or driver now: a
// read gets what is stored, and that would be another device's.
func pruneTargets(ctx context.Context, st *store.Store, targets []driver.TargetConfig) error {
	stored, err := st.ListTargets(ctx)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, t := range targets {
		keep[t.ID] = t.Enabled && !slices.ContainsFunc(stored, func(old driver.TargetConfig) bool {
			return old.ID == t.ID && (old.Driver != t.Driver || old.Endpoint != t.Endpoint)
		})
	}
	return st.PruneTargets(ctx, keep)
}

func registerDrivers(reg *driver.Registry) {
	for _, d := range []driver.Driver{
		andaru.New(),
		openwrt.New(),
		opnsense.New(),
		pfsense.New(),
		rtlplayground.New(),
		snmp.New(),
		unifi.New(),
	} {
		_ = reg.Register(d)
	}
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ingressOnlyMode says the API answers only the ingress proxy: a Home Assistant add-on (its options given) without a
// token, unless an unauthenticated API was asked for.
func ingressOnlyMode(token, haOptions string, allowUnauth bool) bool {
	return token == "" && haOptions != "" && !allowUnauth
}
