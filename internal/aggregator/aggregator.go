package aggregator

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kerolt/netprobe/internal/cgroup"
	"github.com/kerolt/netprobe/internal/config"
	"github.com/kerolt/netprobe/internal/events"
	"github.com/kerolt/netprobe/internal/metrics"
	"github.com/kerolt/netprobe/internal/storage"
)

// Sink 用于持久化已结束的连接记录和 DNS 记录（由 *storage.Store 实现）。
type Sink interface {
	EnqueueConnection(storage.ConnectionRecord) bool
	EnqueueDNS(storage.DNSRecord) bool
	Dropped() uint64
}

// StreamPublisher 将解码后的事件广播给 JSONL 文件/标准输出与 HTTP 流订阅方。
type StreamPublisher interface {
	Publish(events.Event)
}

type activeConn struct {
	id           string
	sockPtr      uint64
	pid          uint32
	tid          uint32
	comm         string
	cgroupID     uint64
	cgroupPath   string
	cgroupLabel  string
	containerID  string
	family       string
	protocol     string
	direction    string
	srcAddr      string
	srcPort      uint16
	dstAddr      string
	dstPort      uint16
	state        string
	errno        int32
	startTime    time.Time
	startKtimeNs uint64
	lastSeen     time.Time
	handshakeNs  int64
	srttUs       uint32
	minRTTUs     uint32
	maxRTTUs     uint32
	rttSamples   uint32
	retransmits  uint32
	bytesTX      uint64
	bytesRX      uint64
	established  bool
	metricActive bool
}

// ProcessSummary 汇总单个 (comm, cgroup) 的连接数、流量、重传和 DNS 统计。
type ProcessSummary struct {
	Comm        string `json:"comm"`
	CgroupPath  string `json:"cgroup_path"`
	ContainerID string `json:"container_id,omitempty"`
	ActiveConns int    `json:"active_conns"`
	TotalConns  uint64 `json:"total_conns"`
	FailedConns uint64 `json:"failed_conns"`
	Retransmits uint64 `json:"retransmits"`
	BytesTX     uint64 `json:"bytes_tx"`
	BytesRX     uint64 `json:"bytes_rx"`
	DNSQueries  uint64 `json:"dns_queries"`
}

type LatencyStats struct {
	Samples int     `json:"samples"`
	P50Ms   float64 `json:"p50_ms"`
	P95Ms   float64 `json:"p95_ms"`
	P99Ms   float64 `json:"p99_ms"`
}

// SummarySnapshot 由 GET /api/v1/summary 返回，并供 netprobe top 消费。
type SummarySnapshot struct {
	StartedAt     time.Time           `json:"started_at"`
	UptimeSeconds float64             `json:"uptime_seconds"`
	ActiveConns   int                 `json:"active_connections"`
	TotalConns    uint64              `json:"total_connections"`
	FailedConns   uint64              `json:"failed_connections"`
	TotalBytesTX  uint64              `json:"total_bytes_tx"`
	TotalBytesRX  uint64              `json:"total_bytes_rx"`
	TotalRetrans  uint64              `json:"total_retransmits"`
	TotalDNS      uint64              `json:"total_dns_queries"`
	TotalEvents   uint64              `json:"total_events"`
	RTT           LatencyStats        `json:"rtt"`
	DNSLatency    LatencyStats        `json:"dns_latency"`
	TopProcesses  []ProcessSummary    `json:"top_processes"`
	RecentDNS     []storage.DNSRecord `json:"recent_dns"`
	Drops         events.DropSnapshot `json:"drops"`
}

// ActiveFilter 定义 GET /api/v1/connections/active 的过滤与排序参数。
type ActiveFilter struct {
	PID     uint32
	Comm    string
	Cgroup  string
	DstPort uint16
	DstAddr string
	SortBy  string // 排序字段：bytes | rtt | retrans | recent
	Limit   int
}

type procKey struct {
	comm       string
	cgroupPath string
}

type ringFloat struct {
	vals []float64
	pos  int
	full bool
}

func newRingFloat(cap int) *ringFloat {
	return &ringFloat{vals: make([]float64, cap)}
}

func (r *ringFloat) add(v float64) {
	r.vals[r.pos] = v
	r.pos++
	if r.pos >= len(r.vals) {
		r.pos = 0
		r.full = true
	}
}

func (r *ringFloat) stats() LatencyStats {
	n := r.pos
	if r.full {
		n = len(r.vals)
	}
	if n == 0 {
		return LatencyStats{}
	}
	cp := make([]float64, n)
	copy(cp, r.vals[:n])
	sort.Float64s(cp)
	pct := func(p float64) float64 {
		idx := int(float64(n-1) * p)
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return cp[idx]
	}
	return LatencyStats{
		Samples: n,
		P50Ms:   pct(0.50),
		P95Ms:   pct(0.95),
		P99Ms:   pct(0.99),
	}
}

// Aggregator 维护活跃连接表、进程统计、Prometheus 指标并向存储层落盘。
type Aggregator struct {
	filters config.CompiledFilters
	metrics *metrics.Exporter
	sink    Sink
	stream  StreamPublisher

	startedAt time.Time

	mu           sync.RWMutex
	active       map[uint64]*activeConn
	procs        map[procKey]*ProcessSummary
	rttRing      *ringFloat
	dnsRing      *ringFloat
	recentDNS    []storage.DNSRecord
	drops        events.DropSnapshot
	totalConns   uint64
	failedConns  uint64
	totalBytesTX uint64
	totalBytesRX uint64
	totalRetrans uint64
	totalDNS     uint64
	totalEvents  uint64
}

func New(filters config.CompiledFilters, exp *metrics.Exporter, sink Sink, stream StreamPublisher) *Aggregator {
	return &Aggregator{
		filters:   filters,
		metrics:   exp,
		sink:      sink,
		stream:    stream,
		startedAt: time.Now().UTC(),
		active:    make(map[uint64]*activeConn, 256),
		procs:     make(map[procKey]*ProcessSummary, 64),
		rttRing:   newRingFloat(4096),
		dnsRing:   newRingFloat(4096),
		recentDNS: make([]storage.DNSRecord, 0, 64),
		drops: events.DropSnapshot{
			BPFRingbuf: make(map[string]uint64),
		},
	}
}

// HandleEvent 处理单条已解码的 TCP 或 DNS 事件。
func (a *Aggregator) HandleEvent(ev events.Event) {
	switch ev.Kind {
	case events.EventDNS:
		if ev.DNS == nil {
			return
		}
		if !a.filters.Match(ev.DNS.PID, ev.DNS.CgroupPath, ev.DNS.SrcPort, ev.DNS.ResolverPort, netip.Addr{}, ev.DNS.ResolverAddr) {
			return
		}
		a.handleDNS(ev.DNS)
		if a.stream != nil {
			a.stream.Publish(ev)
		}
	default:
		if ev.TCP == nil {
			return
		}
		if !a.filters.Match(ev.TCP.PID, ev.TCP.CgroupPath, ev.TCP.SrcPort, ev.TCP.DstPort, ev.TCP.SrcAddr, ev.TCP.DstAddr) {
			return
		}
		a.handleTCP(ev.TCP)
		if a.stream != nil {
			a.stream.Publish(ev)
		}
	}
}

func (a *Aggregator) handleTCP(ev *events.TCPEvent) {
	if a.metrics != nil {
		a.metrics.IncEvent(ev.TypeName)
	}

	_, _, cgLabel := cgroup.ParseContainerInfo(ev.CgroupPath)
	comm := ev.Comm
	if comm == "" {
		comm = "unknown"
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.totalEvents++

	c, exists := a.active[ev.SockPtr]
	if !exists && ev.Type != events.EventTCPClose {
		c = a.newActiveConn(ev, comm, cgLabel)
		a.active[ev.SockPtr] = c
	} else if !exists && ev.Type == events.EventTCPClose {
		c = a.newActiveConn(ev, comm, cgLabel)
	}

	// 若后续事件补充了 PID/comm/cgroup 归属，则回填先前未知的连接信息。
	if c.pid == 0 && ev.PID != 0 {
		c.pid = ev.PID
		c.tid = ev.TID
		c.comm = comm
		c.cgroupID = ev.CgroupID
		c.cgroupPath = ev.CgroupPath
		c.cgroupLabel = cgLabel
		c.containerID = ev.ContainerID
	}
	if c.direction == "unknown" && ev.Direction != "unknown" {
		c.direction = ev.Direction
	}
	if c.srcAddr == "" && ev.SrcAddr.IsValid() {
		c.srcAddr = ev.SrcAddr.String()
		c.srcPort = ev.SrcPort
	}
	if c.dstAddr == "" && ev.DstAddr.IsValid() {
		c.dstAddr = ev.DstAddr.String()
		c.dstPort = ev.DstPort
	}
	c.lastSeen = ev.Timestamp
	if ev.NewStateName != "" {
		c.state = ev.NewStateName
	}
	if ev.Errno != 0 {
		c.errno = ev.Errno
	}

	ps := a.procStatLocked(c.comm, c.cgroupPath, c.containerID)

	// 按差值统计流量字节数（内核单连接字节计数单调递增）。
	if ev.BytesTX > c.bytesTX {
		delta := ev.BytesTX - c.bytesTX
		c.bytesTX = ev.BytesTX
		a.totalBytesTX += delta
		ps.BytesTX += delta
		if a.metrics != nil {
			a.metrics.AddBytes("tx", c.comm, c.cgroupLabel, delta)
		}
	}
	if ev.BytesRX > c.bytesRX {
		delta := ev.BytesRX - c.bytesRX
		c.bytesRX = ev.BytesRX
		a.totalBytesRX += delta
		ps.BytesRX += delta
		if a.metrics != nil {
			a.metrics.AddBytes("rx", c.comm, c.cgroupLabel, delta)
		}
	}

	// 更新 RTT 样本统计。
	if ev.SRTTUs > 0 {
		c.srttUs = ev.SRTTUs
		if c.minRTTUs == 0 || ev.SRTTUs < c.minRTTUs {
			c.minRTTUs = ev.SRTTUs
		}
		if ev.SRTTUs > c.maxRTTUs {
			c.maxRTTUs = ev.SRTTUs
		}
		if ev.Type == events.EventTCPRTT || c.rttSamples == 0 {
			c.rttSamples++
			a.rttRing.add(float64(ev.SRTTUs) / 1000.0)
			if a.metrics != nil {
				a.metrics.ObserveRTT(c.comm, c.cgroupLabel, float64(ev.SRTTUs)/1e6)
			}
		}
	}

	switch ev.Type {
	case events.EventTCPAccept:
		c.direction = "inbound"
		if !c.established {
			c.established = true
			a.totalConns++
			ps.TotalConns++
			if !c.metricActive {
				c.metricActive = true
				ps.ActiveConns++
				if a.metrics != nil {
					a.metrics.AddActiveConnection(c.direction, c.comm, c.cgroupLabel, 1)
				}
			}
			if a.metrics != nil {
				a.metrics.IncConnection(c.direction, "established", c.comm, c.cgroupLabel)
			}
		}

	case events.EventTCPState:
		if ev.NewState == events.TCPSynSent && !c.metricActive {
			c.metricActive = true
			ps.ActiveConns++
			if a.metrics != nil {
				a.metrics.AddActiveConnection(c.direction, c.comm, c.cgroupLabel, 1)
			}
		}
		if ev.NewState == events.TCPEstablished && !c.established {
			c.established = true
			a.totalConns++
			ps.TotalConns++
			if !c.metricActive {
				c.metricActive = true
				ps.ActiveConns++
				if a.metrics != nil {
					a.metrics.AddActiveConnection(c.direction, c.comm, c.cgroupLabel, 1)
				}
			}
			if c.startKtimeNs > 0 && ev.KtimeNs > c.startKtimeNs && c.direction == "outbound" {
				c.handshakeNs = int64(ev.KtimeNs - c.startKtimeNs)
				if a.metrics != nil {
					a.metrics.ObserveHandshake(c.direction, c.comm, c.cgroupLabel, float64(c.handshakeNs)/1e9)
				}
			}
			if a.metrics != nil {
				a.metrics.IncConnection(c.direction, "established", c.comm, c.cgroupLabel)
			}
		}

	case events.EventTCPRetransmit:
		delta := uint64(1)
		if ev.RetransCount > c.retransmits {
			delta = uint64(ev.RetransCount - c.retransmits)
			c.retransmits = ev.RetransCount
		} else {
			c.retransmits++
		}
		a.totalRetrans += delta
		ps.Retransmits += delta
		if a.metrics != nil {
			a.metrics.AddRetransmits(c.comm, c.cgroupLabel, delta)
		}

	case events.EventTCPClose:
		status := "closed"
		if c.errno != 0 || (!c.established && ev.OldState == events.TCPSynSent) {
			status = "failed"
			a.failedConns++
			ps.FailedConns++
			if !c.established {
				a.totalConns++
				ps.TotalConns++
			}
		}
		if c.metricActive {
			c.metricActive = false
			if ps.ActiveConns > 0 {
				ps.ActiveConns--
			}
			if a.metrics != nil {
				a.metrics.AddActiveConnection(c.direction, c.comm, c.cgroupLabel, -1)
			}
		}
		if a.metrics != nil {
			a.metrics.IncConnection(c.direction, status, c.comm, c.cgroupLabel)
		}
		delete(a.active, ev.SockPtr)

		rec := c.toRecord(status, ev.Timestamp)
		if a.sink != nil {
			a.sink.EnqueueConnection(rec)
		}
	}
}

func (a *Aggregator) handleDNS(ev *events.DNSEvent) {
	if a.metrics != nil {
		a.metrics.IncEvent(ev.TypeName)
	}
	_, _, cgLabel := cgroup.ParseContainerInfo(ev.CgroupPath)
	comm := ev.Comm
	if comm == "" {
		comm = "unknown"
	}
	resolver := ""
	if ev.ResolverAddr.IsValid() {
		resolver = ev.ResolverAddr.String()
	}

	rec := storage.DNSRecord{
		Timestamp:    ev.Timestamp,
		PID:          ev.PID,
		TID:          ev.TID,
		Comm:         comm,
		CgroupID:     ev.CgroupID,
		CgroupPath:   ev.CgroupPath,
		ContainerID:  ev.ContainerID,
		ResolverAddr: resolver,
		ResolverPort: ev.ResolverPort,
		TxID:         ev.TxID,
		RCode:        ev.RCode,
		RCodeNum:     ev.RCodeNum,
		DurationMs:   ev.DurationMs,
		DurationNs:   int64(ev.DurationNs),
		QType:        ev.QType,
		QName:        ev.QName,
	}

	a.mu.Lock()
	a.totalEvents++
	a.totalDNS++
	ps := a.procStatLocked(comm, ev.CgroupPath, ev.ContainerID)
	ps.DNSQueries++
	a.dnsRing.add(ev.DurationMs)
	a.recentDNS = append(a.recentDNS, rec)
	if len(a.recentDNS) > 64 {
		a.recentDNS = a.recentDNS[len(a.recentDNS)-64:]
	}
	a.mu.Unlock()

	if a.metrics != nil {
		a.metrics.ObserveDNS(ev.RCode, resolver, comm, cgLabel, float64(ev.DurationNs)/1e9)
	}
	if a.sink != nil {
		a.sink.EnqueueDNS(rec)
	}
}

func (a *Aggregator) newActiveConn(ev *events.TCPEvent, comm, cgLabel string) *activeConn {
	startTime := ev.Timestamp
	if ev.StartNs > 0 && ev.KtimeNs > ev.StartNs {
		diff := time.Duration(ev.KtimeNs - ev.StartNs)
		startTime = ev.Timestamp.Add(-diff)
	}
	src := ""
	if ev.SrcAddr.IsValid() {
		src = ev.SrcAddr.String()
	}
	dst := ""
	if ev.DstAddr.IsValid() {
		dst = ev.DstAddr.String()
	}
	return &activeConn{
		id:           fmt.Sprintf("0x%x-%d", ev.SockPtr, startTime.UnixNano()),
		sockPtr:      ev.SockPtr,
		pid:          ev.PID,
		tid:          ev.TID,
		comm:         comm,
		cgroupID:     ev.CgroupID,
		cgroupPath:   ev.CgroupPath,
		cgroupLabel:  cgLabel,
		containerID:  ev.ContainerID,
		family:       ev.Family,
		protocol:     ev.Protocol,
		direction:    ev.Direction,
		srcAddr:      src,
		srcPort:      ev.SrcPort,
		dstAddr:      dst,
		dstPort:      ev.DstPort,
		state:        ev.NewStateName,
		errno:        ev.Errno,
		startTime:    startTime,
		startKtimeNs: ev.StartNs,
		lastSeen:     ev.Timestamp,
	}
}

func (c *activeConn) toRecord(status string, now time.Time) storage.ConnectionRecord {
	durNs := now.Sub(c.startTime).Nanoseconds()
	if durNs < 0 {
		durNs = 0
	}
	rec := storage.ConnectionRecord{
		ID:          c.id,
		SockPtr:     c.sockPtr,
		PID:         c.pid,
		TID:         c.tid,
		Comm:        c.comm,
		CgroupID:    c.cgroupID,
		CgroupPath:  c.cgroupPath,
		ContainerID: c.containerID,
		Family:      c.family,
		Protocol:    c.protocol,
		Direction:   c.direction,
		SrcAddr:     c.srcAddr,
		SrcPort:     c.srcPort,
		DstAddr:     c.dstAddr,
		DstPort:     c.dstPort,
		State:       c.state,
		Status:      status,
		Errno:       c.errno,
		StartTime:   c.startTime,
		DurationMs:  float64(durNs) / 1e6,
		HandshakeMs: float64(c.handshakeNs) / 1e6,
		SRTTUs:      c.srttUs,
		MinRTTUs:    c.minRTTUs,
		MaxRTTUs:    c.maxRTTUs,
		RTTSamples:  c.rttSamples,
		Retransmits: c.retransmits,
		BytesTX:     c.bytesTX,
		BytesRX:     c.bytesRX,
		DurationNs:  durNs,
		HandshakeNs: c.handshakeNs,
	}
	if status != "active" {
		et := now
		rec.EndTime = &et
	}
	return rec
}

func (a *Aggregator) procStatLocked(comm, cgPath, ctrID string) *ProcessSummary {
	k := procKey{comm: comm, cgroupPath: cgPath}
	ps, ok := a.procs[k]
	if !ok {
		ps = &ProcessSummary{
			Comm:        comm,
			CgroupPath:  cgPath,
			ContainerID: ctrID,
		}
		a.procs[k] = ps
	}
	return ps
}

// UpdateDrops 保存最新丢弃计数快照并同步到 Prometheus 指标。
func (a *Aggregator) UpdateDrops(snap events.DropSnapshot) {
	if a.sink != nil {
		sinkDropped := a.sink.Dropped()
		snap.UserspaceQueue += sinkDropped
		snap.TotalDropped += sinkDropped
	}
	a.mu.Lock()
	a.drops = snap
	a.mu.Unlock()
	if a.metrics != nil {
		a.metrics.UpdateDrops(snap)
	}
}

// Drops 返回最新的合并丢弃计数快照。
func (a *Aggregator) Drops() events.DropSnapshot {
	a.mu.RLock()
	defer a.mu.RUnlock()
	cp := a.drops
	cp.BPFRingbuf = make(map[string]uint64, len(a.drops.BPFRingbuf))
	for k, v := range a.drops.BPFRingbuf {
		cp.BPFRingbuf[k] = v
	}
	return cp
}

// ReapStale 清理超过 maxIdle 未收到任何事件的陈旧活跃连接。
func (a *Aggregator) ReapStale(maxIdle time.Duration) int {
	now := time.Now().UTC()
	reaped := 0
	a.mu.Lock()
	defer a.mu.Unlock()
	for sk, c := range a.active {
		if now.Sub(c.lastSeen) > maxIdle {
			if c.metricActive {
				c.metricActive = false
				if ps, ok := a.procs[procKey{comm: c.comm, cgroupPath: c.cgroupPath}]; ok && ps.ActiveConns > 0 {
					ps.ActiveConns--
				}
				if a.metrics != nil {
					a.metrics.AddActiveConnection(c.direction, c.comm, c.cgroupLabel, -1)
				}
			}
			delete(a.active, sk)
			if a.sink != nil {
				a.sink.EnqueueConnection(c.toRecord("closed", c.lastSeen))
			}
			reaped++
		}
	}
	return reaped
}

// FlushActiveOnShutdown 在退出前将仍处于活跃状态的连接快照写入存储。
func (a *Aggregator) FlushActiveOnShutdown() {
	if a.sink == nil {
		return
	}
	now := time.Now().UTC()
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, c := range a.active {
		a.sink.EnqueueConnection(c.toRecord("active", now))
	}
}

// ActiveConnections 返回过滤并排序后的当前活跃连接列表。
func (a *Aggregator) ActiveConnections(f ActiveFilter) []storage.ConnectionRecord {
	var dstPrefix *netip.Prefix
	if f.DstAddr != "" && strings.Contains(f.DstAddr, "/") {
		if pfx, err := netip.ParsePrefix(f.DstAddr); err == nil {
			dstPrefix = &pfx
		}
	}

	now := time.Now().UTC()
	a.mu.RLock()
	out := make([]storage.ConnectionRecord, 0, len(a.active))
	for _, c := range a.active {
		if f.PID > 0 && c.pid != f.PID {
			continue
		}
		if f.Comm != "" && c.comm != f.Comm {
			continue
		}
		if f.Cgroup != "" && !strings.Contains(c.cgroupPath, f.Cgroup) {
			continue
		}
		if f.DstPort > 0 && c.dstPort != f.DstPort {
			continue
		}
		if f.DstAddr != "" {
			if dstPrefix != nil {
				addr, err := netip.ParseAddr(c.dstAddr)
				if err != nil || !dstPrefix.Contains(addr) {
					continue
				}
			} else if c.dstAddr != f.DstAddr {
				continue
			}
		}
		out = append(out, c.toRecord("active", now))
	}
	a.mu.RUnlock()

	switch f.SortBy {
	case "rtt":
		sort.Slice(out, func(i, j int) bool { return out[i].SRTTUs > out[j].SRTTUs })
	case "retrans":
		sort.Slice(out, func(i, j int) bool { return out[i].Retransmits > out[j].Retransmits })
	case "recent":
		sort.Slice(out, func(i, j int) bool { return out[i].StartTime.After(out[j].StartTime) })
	default: // 默认按总字节数降序
		sort.Slice(out, func(i, j int) bool {
			return (out[i].BytesTX + out[i].BytesRX) > (out[j].BytesTX + out[j].BytesRX)
		})
	}

	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out
}

// Summary 返回当前时刻的探针运行摘要与进程流量排行。
func (a *Aggregator) Summary(topN int) SummarySnapshot {
	if topN <= 0 {
		topN = 10
	}

	a.mu.RLock()
	defer a.mu.RUnlock()

	procs := make([]ProcessSummary, 0, len(a.procs))
	for _, p := range a.procs {
		procs = append(procs, *p)
	}
	sort.Slice(procs, func(i, j int) bool {
		bi := procs[i].BytesTX + procs[i].BytesRX
		bj := procs[j].BytesTX + procs[j].BytesRX
		if bi != bj {
			return bi > bj
		}
		return procs[i].TotalConns > procs[j].TotalConns
	})
	if len(procs) > topN {
		procs = procs[:topN]
	}

	// 按时间倒序返回最近 DNS 记录（最多 topN 条）。
	dnsCount := len(a.recentDNS)
	if dnsCount > topN {
		dnsCount = topN
	}
	recentDNS := make([]storage.DNSRecord, 0, dnsCount)
	for i := len(a.recentDNS) - 1; i >= 0 && len(recentDNS) < dnsCount; i-- {
		recentDNS = append(recentDNS, a.recentDNS[i])
	}

	drops := a.drops
	drops.BPFRingbuf = make(map[string]uint64, len(a.drops.BPFRingbuf))
	for k, v := range a.drops.BPFRingbuf {
		drops.BPFRingbuf[k] = v
	}

	return SummarySnapshot{
		StartedAt:     a.startedAt,
		UptimeSeconds: time.Since(a.startedAt).Seconds(),
		ActiveConns:   len(a.active),
		TotalConns:    a.totalConns,
		FailedConns:   a.failedConns,
		TotalBytesTX:  a.totalBytesTX,
		TotalBytesRX:  a.totalBytesRX,
		TotalRetrans:  a.totalRetrans,
		TotalDNS:      a.totalDNS,
		TotalEvents:   a.totalEvents,
		RTT:           a.rttRing.stats(),
		DNSLatency:    a.dnsRing.stats(),
		TopProcesses:  procs,
		RecentDNS:     recentDNS,
		Drops:         drops,
	}
}
