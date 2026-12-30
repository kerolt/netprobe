package api

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kerolt/netprobe/internal/aggregator"
	"github.com/kerolt/netprobe/internal/bpf"
	"github.com/kerolt/netprobe/internal/metrics"
	"github.com/kerolt/netprobe/internal/storage"
)

//go:embed ui.html
var summaryHTML []byte

// Server 暴露 /metrics、/healthz、/api/v1/... 与只读 HTML 汇总页。
type Server struct {
	agg     *aggregator.Aggregator
	store   *storage.Store
	metrics *metrics.Exporter
	hub     *StreamHub
	probes  []bpf.ProbeStatus
	kernel  string
	started time.Time
	mux     *http.ServeMux
}

type ServerOptions struct {
	Aggregator *aggregator.Aggregator
	Store      *storage.Store
	Metrics    *metrics.Exporter
	Hub        *StreamHub
	Probes     []bpf.ProbeStatus
	Kernel     string
}

func NewServer(opts ServerOptions) *Server {
	s := &Server{
		agg:     opts.Aggregator,
		store:   opts.Store,
		metrics: opts.Metrics,
		hub:     opts.Hub,
		probes:  opts.Probes,
		kernel:  opts.Kernel,
		started: time.Now().UTC(),
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	if s.metrics != nil {
		s.mux.Handle("GET /metrics", s.metrics.Handler())
	}
	s.mux.HandleFunc("GET /api/v1/summary", s.handleSummary)
	s.mux.HandleFunc("GET /api/v1/connections/active", s.handleActiveConnections)
	s.mux.HandleFunc("GET /api/v1/connections", s.handleQueryConnections)
	s.mux.HandleFunc("GET /api/v1/dns", s.handleQueryDNS)
	s.mux.HandleFunc("GET /api/v1/stats/drops", s.handleDrops)
	s.mux.HandleFunc("GET /api/v1/events/stream", s.handleEventStream)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(summaryHTML)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"kernel":         s.kernel,
		"uptime_seconds": time.Since(s.started).Seconds(),
		"probes":         s.probes,
	})
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	topN, err := parseOptInt(r.URL.Query().Get("top_n"), 10, 1, 200)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid top_n: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.agg.Summary(topN))
}

func (s *Server) handleActiveConnections(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	pid, err := parseOptUint32(q.Get("pid"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid pid: "+err.Error())
		return
	}
	dstPort, err := parseOptUint16(q.Get("dst_port"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid dst_port: "+err.Error())
		return
	}
	limit, err := parseOptInt(q.Get("limit"), 100, 1, 10000)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid limit: "+err.Error())
		return
	}

	conns := s.agg.ActiveConnections(aggregator.ActiveFilter{
		PID:     pid,
		Comm:    strings.TrimSpace(q.Get("comm")),
		Cgroup:  strings.TrimSpace(q.Get("cgroup")),
		DstPort: dstPort,
		DstAddr: strings.TrimSpace(q.Get("dst_addr")),
		SortBy:  strings.TrimSpace(q.Get("sort")),
		Limit:   limit,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"connections": conns,
		"count":       len(conns),
	})
}

func (s *Server) handleQueryConnections(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "history storage is disabled")
		return
	}
	q := r.URL.Query()
	now := time.Now().UTC()

	from, err := ParseTimeOrDuration(q.Get("from"), now)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid from: "+err.Error())
		return
	}
	to, err := ParseTimeOrDuration(q.Get("to"), now)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid to: "+err.Error())
		return
	}
	pid, err := parseOptUint32(q.Get("pid"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid pid: "+err.Error())
		return
	}
	dstPort, err := parseOptUint16(q.Get("dst_port"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid dst_port: "+err.Error())
		return
	}
	limit, err := parseOptInt(q.Get("limit"), 100, 1, 10000)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid limit: "+err.Error())
		return
	}
	offset, err := parseOptInt(q.Get("offset"), 0, 0, 1_000_000)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid offset: "+err.Error())
		return
	}

	conns, err := s.store.QueryConnections(r.Context(), storage.ConnQuery{
		From:    from,
		To:      to,
		PID:     pid,
		Comm:    strings.TrimSpace(q.Get("comm")),
		Cgroup:  strings.TrimSpace(q.Get("cgroup")),
		DstPort: dstPort,
		DstAddr: strings.TrimSpace(q.Get("dst_addr")),
		Status:  strings.TrimSpace(q.Get("status")),
		Limit:   limit,
		Offset:  offset,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connections": conns,
		"count":       len(conns),
	})
}

func (s *Server) handleQueryDNS(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeErr(w, http.StatusServiceUnavailable, "history storage is disabled")
		return
	}
	q := r.URL.Query()
	now := time.Now().UTC()

	from, err := ParseTimeOrDuration(q.Get("from"), now)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid from: "+err.Error())
		return
	}
	to, err := ParseTimeOrDuration(q.Get("to"), now)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid to: "+err.Error())
		return
	}
	pid, err := parseOptUint32(q.Get("pid"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid pid: "+err.Error())
		return
	}
	var minMs float64
	if raw := strings.TrimSpace(q.Get("min_ms")); raw != "" {
		v, perr := strconv.ParseFloat(raw, 64)
		if perr != nil || v < 0 {
			writeErr(w, http.StatusBadRequest, "invalid min_ms")
			return
		}
		minMs = v
	}
	limit, err := parseOptInt(q.Get("limit"), 100, 1, 10000)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid limit: "+err.Error())
		return
	}
	offset, err := parseOptInt(q.Get("offset"), 0, 0, 1_000_000)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid offset: "+err.Error())
		return
	}

	recs, err := s.store.QueryDNS(r.Context(), storage.DNSQuery{
		From:          from,
		To:            to,
		PID:           pid,
		Comm:          strings.TrimSpace(q.Get("comm")),
		Cgroup:        strings.TrimSpace(q.Get("cgroup")),
		Resolver:      strings.TrimSpace(q.Get("resolver")),
		RCode:         strings.TrimSpace(q.Get("rcode")),
		MinDurationMs: minMs,
		Limit:         limit,
		Offset:        offset,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dns":   recs,
		"count": len(recs),
	})
}

func (s *Server) handleDrops(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.agg.Drops())
}

func (s *Server) handleEventStream(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil {
		writeErr(w, http.StatusServiceUnavailable, "event stream hub unavailable")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	q := r.URL.Query()
	pid, err := parseOptUint32(q.Get("pid"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid pid: "+err.Error())
		return
	}
	dstPort, err := parseOptUint16(q.Get("dst_port"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid dst_port: "+err.Error())
		return
	}

	ch, unsub := s.hub.Subscribe(StreamFilter{
		EventType: strings.TrimSpace(q.Get("type")),
		PID:       pid,
		Comm:      strings.TrimSpace(q.Get("comm")),
		DstPort:   dstPort,
	})
	defer unsub()

	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case line, ok := <-ch:
			if !ok {
				return
			}
			if _, err := w.Write(line); err != nil {
				return
			}
			if _, err := w.Write([]byte{'\n'}); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// ParseTimeOrDuration 解析 RFC3339 时间戳或相对时长（如 "15m" 表示 now-15m）。
func ParseTimeOrDuration(raw string, now time.Time) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d < 0 {
			d = -d
		}
		return now.Add(-d).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("expected RFC3339 timestamp or duration, got %q", s)
}

func parseOptUint32(raw string) (uint32, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err
}

func parseOptUint16(raw string) (uint16, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, err
	}
	if v == 0 {
		return 0, fmt.Errorf("must be in 1..65535")
	}
	return uint16(v), nil
}

func parseOptInt(raw string, def, minVal, maxVal int) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return def, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, err
	}
	if v < minVal || v > maxVal {
		return 0, fmt.Errorf("must be in %d..%d", minVal, maxVal)
	}
	return v, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// ListenAndServe 启动 HTTP 服务，并在 ctx 取消时优雅关闭。
func ListenAndServe(ctx context.Context, addr string, handler http.Handler) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}
