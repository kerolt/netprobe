package metrics

import (
	"net/http"
	"runtime"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/kerolt/netprobe/internal/events"
)

const (
	otherLabel       = "_other"
	defaultMaxGroups = 500
)

// Exporter 管理全部固定命名的 netprobe_* Prometheus 指标，并提供标签基数保护。
type Exporter struct {
	reg            *prometheus.Registry
	maxLabelGroups int

	mu          sync.Mutex
	seenGroups  map[labelKey]struct{}
	lastDrops   events.DropSnapshot
	initialized bool

	tcpConnections *prometheus.CounterVec
	tcpActive      *prometheus.GaugeVec
	tcpHandshake   *prometheus.HistogramVec
	tcpRTT         *prometheus.HistogramVec
	tcpRetransmits *prometheus.CounterVec
	tcpBytes       *prometheus.CounterVec
	dnsQueries     *prometheus.CounterVec
	dnsDuration    *prometheus.HistogramVec
	eventsTotal    *prometheus.CounterVec
	eventsDropped  *prometheus.CounterVec
	buildInfo      *prometheus.GaugeVec
}

type labelKey struct {
	comm   string
	cgroup string
}

// New 创建并在独立 Registry 中注册全部 netprobe_* Prometheus 指标。
func New(maxLabelGroups int, version, kernel string) *Exporter {
	if maxLabelGroups <= 0 {
		maxLabelGroups = defaultMaxGroups
	}
	reg := prometheus.NewRegistry()

	e := &Exporter{
		reg:            reg,
		maxLabelGroups: maxLabelGroups,
		seenGroups:     make(map[labelKey]struct{}, 64),

		tcpConnections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "netprobe_tcp_connections_total",
			Help: "Total TCP connection lifecycle transitions (established, closed, failed).",
		}, []string{"direction", "status", "comm", "cgroup"}),

		tcpActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "netprobe_tcp_active_connections",
			Help: "Current number of active tracked TCP connections.",
		}, []string{"direction", "comm", "cgroup"}),

		tcpHandshake: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "netprobe_tcp_handshake_duration_seconds",
			Help:    "TCP handshake latency in seconds (SYN_SENT to ESTABLISHED).",
			Buckets: []float64{0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}, []string{"direction", "comm", "cgroup"}),

		tcpRTT: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "netprobe_tcp_rtt_seconds",
			Help:    "Observed TCP smoothed RTT samples in seconds.",
			Buckets: []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5},
		}, []string{"comm", "cgroup"}),

		tcpRetransmits: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "netprobe_tcp_retransmits_total",
			Help: "Total observed TCP packet retransmissions.",
		}, []string{"comm", "cgroup"}),

		tcpBytes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "netprobe_tcp_bytes_total",
			Help: "Total TCP bytes transferred (tx or rx).",
		}, []string{"direction", "comm", "cgroup"}),

		dnsQueries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "netprobe_dns_queries_total",
			Help: "Total observed UDP DNS queries by rcode and resolver.",
		}, []string{"rcode", "resolver", "comm", "cgroup"}),

		dnsDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "netprobe_dns_query_duration_seconds",
			Help:    "Observed UDP DNS query-response latency in seconds.",
			Buckets: []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}, []string{"rcode", "resolver", "comm", "cgroup"}),

		eventsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "netprobe_events_total",
			Help: "Total decoded eBPF events processed by userspace.",
		}, []string{"type"}),

		eventsDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "netprobe_events_dropped_total",
			Help: "Total events dropped in BPF ringbuf, BPF maps, userspace queues, or decoder.",
		}, []string{"source", "path"}),

		buildInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "netprobe_build_info",
			Help: "Static build and runtime environment info for netprobe.",
		}, []string{"version", "go_version", "kernel"}),
	}

	reg.MustRegister(
		e.tcpConnections,
		e.tcpActive,
		e.tcpHandshake,
		e.tcpRTT,
		e.tcpRetransmits,
		e.tcpBytes,
		e.dnsQueries,
		e.dnsDuration,
		e.eventsTotal,
		e.eventsDropped,
		e.buildInfo,
	)

	if version == "" {
		version = "dev"
	}
	if kernel == "" {
		kernel = "unknown"
	}
	e.buildInfo.WithLabelValues(version, runtime.Version(), kernel).Set(1)
	return e
}

func (e *Exporter) boundLabels(comm, cgroup string) (string, string) {
	if comm == "" {
		comm = "unknown"
	}
	if cgroup == "" {
		cgroup = "/"
	}
	key := labelKey{comm: comm, cgroup: cgroup}

	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.seenGroups[key]; ok {
		return comm, cgroup
	}
	if len(e.seenGroups) < e.maxLabelGroups {
		e.seenGroups[key] = struct{}{}
		return comm, cgroup
	}
	return otherLabel, otherLabel
}

func (e *Exporter) IncEvent(evType string) {
	e.eventsTotal.WithLabelValues(evType).Inc()
}

func (e *Exporter) IncConnection(direction, status, comm, cgroup string) {
	c, g := e.boundLabels(comm, cgroup)
	e.tcpConnections.WithLabelValues(direction, status, c, g).Inc()
}

func (e *Exporter) AddActiveConnection(direction, comm, cgroup string, delta float64) {
	c, g := e.boundLabels(comm, cgroup)
	e.tcpActive.WithLabelValues(direction, c, g).Add(delta)
}

func (e *Exporter) ObserveHandshake(direction, comm, cgroup string, seconds float64) {
	if seconds <= 0 {
		return
	}
	c, g := e.boundLabels(comm, cgroup)
	e.tcpHandshake.WithLabelValues(direction, c, g).Observe(seconds)
}

func (e *Exporter) ObserveRTT(comm, cgroup string, seconds float64) {
	if seconds <= 0 {
		return
	}
	c, g := e.boundLabels(comm, cgroup)
	e.tcpRTT.WithLabelValues(c, g).Observe(seconds)
}

func (e *Exporter) AddRetransmits(comm, cgroup string, delta uint64) {
	if delta == 0 {
		return
	}
	c, g := e.boundLabels(comm, cgroup)
	e.tcpRetransmits.WithLabelValues(c, g).Add(float64(delta))
}

func (e *Exporter) AddBytes(direction, comm, cgroup string, delta uint64) {
	if delta == 0 {
		return
	}
	c, g := e.boundLabels(comm, cgroup)
	e.tcpBytes.WithLabelValues(direction, c, g).Add(float64(delta))
}

func (e *Exporter) ObserveDNS(rcode, resolver, comm, cgroup string, seconds float64) {
	c, g := e.boundLabels(comm, cgroup)
	if resolver == "" {
		resolver = "unknown"
	}
	e.dnsQueries.WithLabelValues(rcode, resolver, c, g).Inc()
	if seconds >= 0 {
		e.dnsDuration.WithLabelValues(rcode, resolver, c, g).Observe(seconds)
	}
}

// UpdateDrops 将累计 DropSnapshot 差值单调写入 Prometheus 丢弃计数器。
func (e *Exporter) UpdateDrops(snap events.DropSnapshot) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !e.initialized {
		e.lastDrops.BPFRingbuf = make(map[string]uint64)
		e.initialized = true
	}

	for path, cur := range snap.BPFRingbuf {
		prev := e.lastDrops.BPFRingbuf[path]
		if cur > prev {
			e.eventsDropped.WithLabelValues("bpf_ringbuf", path).Add(float64(cur - prev))
			e.lastDrops.BPFRingbuf[path] = cur
		}
	}
	if snap.BPFMapFull > e.lastDrops.BPFMapFull {
		e.eventsDropped.WithLabelValues("bpf_map_full", "map_full").Add(float64(snap.BPFMapFull - e.lastDrops.BPFMapFull))
		e.lastDrops.BPFMapFull = snap.BPFMapFull
	}
	if snap.UserspaceQueue > e.lastDrops.UserspaceQueue {
		e.eventsDropped.WithLabelValues("userspace_queue", "all").Add(float64(snap.UserspaceQueue - e.lastDrops.UserspaceQueue))
		e.lastDrops.UserspaceQueue = snap.UserspaceQueue
	}
	if snap.DecodeErrors > e.lastDrops.DecodeErrors {
		e.eventsDropped.WithLabelValues("decode_error", "all").Add(float64(snap.DecodeErrors - e.lastDrops.DecodeErrors))
		e.lastDrops.DecodeErrors = snap.DecodeErrors
	}
}

// Registry 返回底层 Prometheus 注册表（便于测试）。
func (e *Exporter) Registry() *prometheus.Registry {
	return e.reg
}

// Handler 返回用于暴露 /metrics 的 HTTP 处理器。
func (e *Exporter) Handler() http.Handler {
	return promhttp.HandlerFor(e.reg, promhttp.HandlerOpts{})
}
