package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/kerolt/netprobe/internal/aggregator"
	"github.com/kerolt/netprobe/internal/api"
	"github.com/kerolt/netprobe/internal/bpf"
	"github.com/kerolt/netprobe/internal/cgroup"
	"github.com/kerolt/netprobe/internal/config"
	"github.com/kerolt/netprobe/internal/events"
	"github.com/kerolt/netprobe/internal/metrics"
	"github.com/kerolt/netprobe/internal/preflight"
	"github.com/kerolt/netprobe/internal/storage"
)

var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "top":
		return cmdTop(args[1:], stdout, stderr)
	case "query":
		return cmdQuery(args[1:], stdout, stderr)
	case "dns":
		return cmdDNS(args[1:], stdout, stderr)
	case "self-check":
		return cmdSelfCheck(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "netprobe %s (commit=%s, built=%s, go=%s, arch=%s/%s)\n",
			Version, Commit, BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `netprobe — eBPF Linux network observation probe

Usage:
  netprobe <command> [flags]

Commands:
  run         Start eBPF collector, SQLite history store, Prometheus /metrics, and HTTP API
  top         Live terminal view of active connections, process traffic, RTT, retransmits, and DNS
  query       Query historical or active TCP connections (via HTTP API or local SQLite DB)
  dns         Query historical UDP DNS records and slow queries
  self-check  Verify Linux kernel version, BTF, tracepoints, cgroup v2, and capabilities
  version     Print version and build metadata`)
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var cfgPath, listenAddr, dbPath, jsonlOut string
	var connOnly, disableDNS, captureQName, skipPreflight bool

	fs.StringVar(&cfgPath, "config", "", "Path to YAML config file")
	fs.StringVar(&cfgPath, "c", "", "Path to YAML config file (shorthand)")
	fs.StringVar(&listenAddr, "listen", "", "HTTP/metrics listen address (overrides config)")
	fs.StringVar(&dbPath, "db", "", "SQLite DB path or :memory: (overrides config)")
	fs.StringVar(&jsonlOut, "jsonl-out", "", "JSONL event output path, or '-' for stdout")
	fs.BoolVar(&connOnly, "connections-only", false, "Collect TCP connection lifecycle only (disable RTT & DNS)")
	fs.BoolVar(&disableDNS, "disable-dns", false, "Disable UDP DNS collection")
	fs.BoolVar(&captureQName, "capture-dns-qname", false, "Capture DNS query names (off by default)")
	fs.BoolVar(&skipPreflight, "skip-preflight", false, "Proceed even if preflight reports FAIL items")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 2
	}
	if listenAddr != "" {
		cfg.ListenAddr = listenAddr
	}
	if dbPath != "" {
		cfg.Storage.Path = dbPath
	}
	if jsonlOut != "" {
		cfg.JSONL.Output = jsonlOut
	}
	if connOnly {
		cfg.EBPF.ConnectionsOnly = true
	}
	if disableDNS {
		cfg.DNS.Enabled = false
	}
	if captureQName {
		cfg.DNS.CaptureQName = true
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "invalid config: %v\n", err)
		return 2
	}

	logger := newLogger(cfg.LogLevel, stderr)

	// 加载内核 BPF 前先执行环境自检。
	pf := preflight.Run(preflight.Options{
		DisableDNS:      !cfg.DNS.Enabled,
		ConnectionsOnly: cfg.EBPF.ConnectionsOnly,
		RTTProbeMode:    cfg.EBPF.RTTProbeMode,
	})
	if !pf.OK && !skipPreflight {
		fmt.Fprint(stderr, pf.FormatText())
		return 2
	}
	for _, c := range pf.Checks {
		if c.Status == preflight.StatusWarn {
			logger.Warn("preflight warning", "check", c.Name, "detail", c.Detail)
		}
	}

	compiledFilters, err := cfg.Filters.Compile()
	if err != nil {
		fmt.Fprintf(stderr, "compile filters: %v\n", err)
		return 2
	}

	// 可选 JSONL 实时输出目标。
	var jsonlWriter io.Writer
	var jsonlFile *os.File
	if cfg.JSONL.Output == "-" {
		jsonlWriter = stdout
	} else if cfg.JSONL.Output != "" {
		f, err := os.OpenFile(cfg.JSONL.Output, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			fmt.Fprintf(stderr, "open jsonl output %q: %v\n", cfg.JSONL.Output, err)
			return 1
		}
		jsonlFile = f
		jsonlWriter = f
	}
	defer func() {
		if jsonlFile != nil {
			_ = jsonlFile.Close()
		}
	}()

	// 打开 SQLite 历史存储。
	store, err := storage.Open(cfg.Storage)
	if err != nil {
		fmt.Fprintf(stderr, "open storage: %v\n", err)
		return 1
	}
	defer store.Close()

	cgResolver := cgroup.NewResolver(cgroup.DefaultMountPath)
	collector, err := bpf.NewCollector(cfg, cgResolver, logger)
	if err != nil {
		fmt.Fprintf(stderr, "start eBPF collector: %v\n", err)
		return 1
	}
	defer collector.Close()

	exp := metrics.New(cfg.Metrics.MaxLabelGroups, Version, pf.Kernel)
	hub := api.NewStreamHub(jsonlWriter, cfg.JSONL.BufferSize)
	defer hub.Close()

	agg := aggregator.New(compiledFilters, exp, store, hub)

	srv := api.NewServer(api.ServerOptions{
		Aggregator: agg,
		Store:      store,
		Metrics:    exp,
		Hub:        hub,
		Probes:     collector.Probes(),
		Kernel:     pf.Kernel,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 定期清理长时间无更新的陈旧活跃连接。
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if n := agg.ReapStale(15 * time.Minute); n > 0 {
					logger.Debug("reaped stale active connections", "count", n)
				}
			}
		}
	}()

	httpErrCh := make(chan error, 1)
	go func() {
		logger.Info("netprobe started",
			"listen", cfg.ListenAddr,
			"db", cfg.Storage.Path,
			"kernel", pf.Kernel,
			"dns", cfg.DNS.Enabled && !cfg.EBPF.ConnectionsOnly,
			"connections_only", cfg.EBPF.ConnectionsOnly,
		)
		httpErrCh <- api.ListenAndServe(ctx, cfg.ListenAddr, srv.Handler())
	}()

	colErr := collector.Run(ctx, agg.HandleEvent, func(snap events.DropSnapshot) {
		hubDrops := hub.Dropped()
		snap.UserspaceQueue += hubDrops
		snap.TotalDropped += hubDrops
		agg.UpdateDrops(snap)
	})

	// 退出前刷盘当前活跃连接快照及待提交 SQLite 批次。
	stop()
	agg.FlushActiveOnShutdown()
	store.Flush()

	httpErr := <-httpErrCh
	if colErr != nil && !errors.Is(colErr, context.Canceled) {
		logger.Error("collector exited with error", "err", colErr)
		return 1
	}
	if httpErr != nil {
		logger.Error("http server exited with error", "err", httpErr)
		return 1
	}
	logger.Info("netprobe stopped cleanly")
	return 0
}

func cmdSelfCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("self-check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var cfgPath string
	var asJSON bool
	fs.StringVar(&cfgPath, "config", "", "Optional YAML config file")
	fs.BoolVar(&asJSON, "json", false, "Output report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	opts := preflight.DefaultOptions()
	if cfgPath != "" {
		cfg, err := config.Load(cfgPath)
		if err != nil {
			fmt.Fprintf(stderr, "config error: %v\n", err)
			return 2
		}
		opts.DisableDNS = !cfg.DNS.Enabled
		opts.ConnectionsOnly = cfg.EBPF.ConnectionsOnly
		opts.RTTProbeMode = cfg.EBPF.RTTProbeMode
	}

	rep := preflight.Run(opts)
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Fprint(stdout, rep.FormatText())
	}
	if !rep.OK {
		return 2
	}
	return 0
}

func newLogger(level string, w io.Writer) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: lvl}))
}
