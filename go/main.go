package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

func main() {
	// Parse config path from args
	configPath := "proxy-config.json"
	if len(os.Args) > 1 {
		configPath = os.Args[1]
	}

	// Load configuration
	cfg, err := LoadConfig(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: load config: %v\n", err)
		os.Exit(1)
	}

	// Setup logging
	logger := SetupLogger(cfg.LogDir)
	defer CloseLogFiles()

	logger.Info("TrackerProxy starting",
		"listen", cfg.Listen,
		"api", cfg.API.Listen,
		"rules", len(cfg.Rules),
		"max_conns", cfg.MaxConns,
		"udp_enabled", cfg.UDP.Enabled,
	)

	// Load CA for MITM
	if err := LoadCA(cfg.CACert, cfg.CAKey); err != nil {
		logger.Error("Failed to load CA (MITM will not work)", "err", err)
	} else {
		logger.Info("CA loaded", "cert", cfg.CACert)
	}

	// Create cert cache directory
	if cfg.CertCacheDir != "" {
		os.MkdirAll(cfg.CertCacheDir, 0755)
	}

	// Create config holder for hot-reload
	cfgHolder := NewConfigHolder(configPath, cfg)

	// Config hot-reload goroutine
	go func() {
		for {
			time.Sleep(5 * time.Second)
			if cfgHolder.CheckReload() {
				logger.Info("Configuration reloaded")
			}
		}
	}()

	startTime := time.Now()

	// Create intercept engine
	engine := NewInterceptEngine(cfg.API.MaxHistory, cfg.InterceptTimeout())

	// Start API server
	apiServer := NewAPIServer(engine, cfg.API.Listen, cfgHolder, startTime, logger)
	go func() {
		logger.Info("API server starting", "addr", cfg.API.Listen)
		if err := apiServer.ListenAndServe(); err != nil && err.Error() != "http: Server closed" {
			logger.Error("API server failed", "err", err)
		}
	}()

	// Connection semaphore
	sem := make(chan struct{}, cfg.MaxConns)

	// Start main listener
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		logger.Error("FATAL: listen failed", "addr", cfg.Listen, "err", err)
		os.Exit(1)
	}
	logger.Info("Proxy listener started", "addr", cfg.Listen)

	// Graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		sig := <-sigCh
		logger.Info("Shutdown signal received", "signal", sig)
		cancel()
		listener.Close()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		apiServer.Shutdown(shutdownCtx)
	}()

	// Accept loop
	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				logger.Info("Listener closed, waiting for active connections...")
				wg.Wait()
				logger.Info("TrackerProxy stopped",
					"uptime", time.Since(startTime).Round(time.Second))
				return
			default:
				logger.Error("Accept error", "err", err)
				continue
			}
		}

		// Acquire semaphore slot
		select {
		case sem <- struct{}{}:
		default:
			logger.Warn("Max connections reached, rejecting", "peer", conn.RemoteAddr())
			conn.Close()
			continue
		}

		wg.Add(1)
		engine.activeConns.Add(1)

		go func(c net.Conn) {
			defer func() {
				<-sem
				engine.activeConns.Add(-1)
				wg.Done()
			}()

			handleConnection(c, cfgHolder, engine, logger)
		}(conn)
	}
}

func handleConnection(conn net.Conn, cfgHolder *ConfigHolder, engine *InterceptEngine, logger *slog.Logger) {
	proto, br, err := DetectProtocol(conn)
	if err != nil {
		logger.Debug("Protocol detection failed", "peer", conn.RemoteAddr(), "err", err)
		conn.Close()
		return
	}

	cfg := cfgHolder.Get()

	switch proto {
	case "socks5":
		HandleSOCKS5(conn, br, cfg, engine, logger)
	case "http":
		HandleHTTP(conn, br, cfg, engine, logger)
	default:
		logger.Debug("Unknown protocol", "peer", conn.RemoteAddr(), "proto", proto)
		conn.Close()
	}
}
