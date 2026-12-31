// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/connlimit"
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
	dbPath := fs.String("db", "", "Where an older version kept its database; nothing is stored there")
	haOptions := fs.String("ha-options", "", "Home Assistant add-on options.json to export as environment (api_token, secrets)")
	haAddon := fs.String("ha-addon", "", "Run as the Home Assistant add-on whose data directory this is: with its options.json as --ha-options, and with the configuration file named there, if it exists yet, unless --config names one")
	allowUnauth := fs.Bool("allow-unauthenticated", false, "Allow serving the API without a token on non-loopback addresses")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if *haAddon != "" {
		*haOptions = filepath.Join(*haAddon, "options.json")
		deleteAddonDatabase(*haAddon, logger)
	}
	if *haOptions != "" {
		named, err := config.ApplyHAOptions(*haOptions)
		if err != nil {
			return err
		}
		if *haAddon != "" && *cfgPath == "" {
			*cfgPath = addonConfig(named)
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

	// Left alone, as it may be any file by now: what an older version kept there held no settings and no credentials.
	if _, err := os.Lstat(cfg.Server.DBPath); err == nil {
		logger.Info("the database of an older version is not used any more; if this file is that one, it can be deleted", "path", cfg.Server.DBPath)
	}
	st := store.New()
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
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		// Else a client that reads no answer keeps its connection, of which there are only so many.
		WriteTimeout: api.AnswerTimeout,
		IdleTimeout:  60 * time.Second,
		// Request contexts end on SIGTERM so open SSE streams don't stall Shutdown for its full timeout.
		BaseContext: func(net.Listener) context.Context { return ctx },
	}

	listener, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		return err
	}
	errCh := make(chan error, 1)
	go func() {
		logger.Info("netplane server listening", "addr", cfg.Server.Listen, "version", Version, "targets", len(cfg.Targets), "drivers", reg.Kinds())
		if err := httpSrv.Serve(connlimit.Connections().Listener(listener)); err != nil && !errors.Is(err, http.ErrServerClosed) {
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

// addonConfigFile is the add-on's configuration file when its options name none. Tests replace it.
var addonConfigFile = "/config/netplane.yaml"

// addonConfig is the configuration file of the add-on, whose options name one, or "" while there is no such file: the
// add-on starts without devices until it is written.
func addonConfig(named string) string {
	path := cmp.Or(named, addonConfigFile)
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return path
}

// deleteAddonDatabase deletes what earlier versions of the add-on had read from the devices. They kept it in
// dir, the data directory, which is the add-on's own, out of the user's reach, and goes into Home Assistant's backups.
// An add-on that cannot delete the files starts all the same.
func deleteAddonDatabase(dir string, logger *slog.Logger) {
	for _, name := range []string{"netplane.db", "netplane.db-wal", "netplane.db-shm"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			logger.Warn("cannot delete the database of an older version", "error", err)
		}
	}
}

// ingressOnlyMode says the API answers only the ingress proxy: a Home Assistant add-on (its options given) without a
// token, unless an unauthenticated API was asked for.
func ingressOnlyMode(token, haOptions string, allowUnauth bool) bool {
	return token == "" && haOptions != "" && !allowUnauth
}
