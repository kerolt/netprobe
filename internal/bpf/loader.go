package bpf

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/kerolt/netprobe/internal/cgroup"
	"github.com/kerolt/netprobe/internal/config"
	"github.com/kerolt/netprobe/internal/events"
)

// ProbeStatus 描述单个逻辑探针在内核中的挂载方式与状态。
type ProbeStatus struct {
	Name     string `json:"name"`
	Mode     string `json:"mode"`
	Target   string `json:"target"`
	Fallback bool   `json:"fallback"`
	Active   bool   `json:"active"`
	Error    string `json:"error,omitempty"`
}

// EventHandler 消费 Collector 解码后的事件。
type EventHandler func(events.Event)

// DropCallback 定期接收内核与用户态丢弃计数快照。
type DropCallback func(events.DropSnapshot)

// Collector 管理 eBPF 对象、探针挂载句柄、ringbuf 读取循环与丢弃计数轮询。
type Collector struct {
	cfg        config.Config
	cgResolver *cgroup.Resolver
	logger     *slog.Logger

	objs         netprobeObjects
	links        []link.Link
	probes       []ProbeStatus
	reader       *ringbuf.Reader
	bootOffsetNs int64

	decodeErrors atomic.Uint64
	queueDrops   atomic.Uint64

	closeOnce sync.Once
}

// NewCollector 加载内嵌 CO-RE BPF 程序、调整映射表大小并挂载全部探针。
func NewCollector(cfg config.Config, cgResolver *cgroup.Resolver, logger *slog.Logger) (*Collector, error) {
	if logger == nil {
		logger = slog.Default()
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		logger.Warn("rlimit.RemoveMemlock failed (may be harmless on kernel >= 5.11)", "err", err)
	}

	spec, err := loadNetprobe()
	if err != nil {
		return nil, fmt.Errorf("load embedded BPF spec: %w", err)
	}

	// 加载进内核前按配置调整映射表容量。
	if m, ok := spec.Maps["events"]; ok && cfg.EBPF.RingbufBytes > 0 {
		m.MaxEntries = uint32(cfg.EBPF.RingbufBytes)
	}
	if m, ok := spec.Maps["conn_meta"]; ok && cfg.EBPF.MaxConnEntries > 0 {
		m.MaxEntries = uint32(cfg.EBPF.MaxConnEntries)
	}
	if m, ok := spec.Maps["dns_inflight"]; ok && cfg.EBPF.MaxDNSInflight > 0 {
		m.MaxEntries = uint32(cfg.EBPF.MaxDNSInflight)
	}

	c := &Collector{
		cfg:          cfg,
		cgResolver:   cgResolver,
		logger:       logger,
		bootOffsetNs: events.EstimateBootOffsetNs(),
	}

	if err := spec.LoadAndAssign(&c.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("BPF verifier rejected program:\n%+v", ve)
		}
		return nil, fmt.Errorf("load BPF objects: %w", err)
	}

	// 将运行时过滤配置写入 filter_cfg[0]。
	fcfg := BuildFilterConfig(cfg, cgResolver)
	var key uint32
	if err := c.objs.FilterCfg.Update(&key, &fcfg, ebpf.UpdateAny); err != nil {
		c.Close()
		return nil, fmt.Errorf("update filter_cfg map: %w", err)
	}

	if err := c.attachAll(); err != nil {
		c.Close()
		return nil, err
	}

	rd, err := ringbuf.NewReader(c.objs.Events)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	c.reader = rd
	return c, nil
}

func (c *Collector) attachAll() error {
	// 1. TCP 状态迁移（必需）：优先 tracepoint，不可用时降级为 kprobe。
	if l, err := link.Tracepoint("sock", "inet_sock_set_state", c.objs.HandleInetSockSetState, nil); err == nil {
		c.links = append(c.links, l)
		c.probes = append(c.probes, ProbeStatus{Name: "tcp_state", Mode: "tracepoint", Target: "sock:inet_sock_set_state", Active: true})
	} else {
		c.logger.Warn("tracepoint sock:inet_sock_set_state unavailable, falling back to kprobe/tcp_set_state", "err", err)
		kl, kerr := link.Kprobe("tcp_set_state", c.objs.HandleTcpSetState, nil)
		if kerr != nil {
			return fmt.Errorf("attach tcp_state failed (tracepoint: %v; kprobe fallback: %w)", err, kerr)
		}
		c.links = append(c.links, kl)
		c.probes = append(c.probes, ProbeStatus{Name: "tcp_state", Mode: "kprobe", Target: "tcp_set_state", Fallback: true, Active: true})
	}

	// 2. TCP 被动建连（accept）。
	if l, err := link.Kretprobe("inet_csk_accept", c.objs.HandleInetCskAccept, nil); err == nil {
		c.links = append(c.links, l)
		c.probes = append(c.probes, ProbeStatus{Name: "tcp_accept", Mode: "kretprobe", Target: "inet_csk_accept", Active: true})
	} else {
		c.logger.Warn("kretprobe inet_csk_accept attach failed; inbound accept attribution degraded", "err", err)
		c.probes = append(c.probes, ProbeStatus{Name: "tcp_accept", Mode: "kretprobe", Target: "inet_csk_accept", Active: false, Error: err.Error()})
	}

	// 3. TCP 连接销毁（用于兜底关闭与清理）。
	if l, err := link.Tracepoint("tcp", "tcp_destroy_sock", c.objs.HandleTcpDestroySock, nil); err == nil {
		c.links = append(c.links, l)
		c.probes = append(c.probes, ProbeStatus{Name: "tcp_destroy", Mode: "tracepoint", Target: "tcp:tcp_destroy_sock", Active: true})
	} else {
		c.logger.Warn("tracepoint tcp:tcp_destroy_sock unavailable; relying on TCP_CLOSE state events", "err", err)
		c.probes = append(c.probes, ProbeStatus{Name: "tcp_destroy", Mode: "tracepoint", Target: "tcp:tcp_destroy_sock", Active: false, Error: err.Error()})
	}

	// 4. TCP 重传与 RTT 采样（connections_only 模式下跳过）。
	if !c.cfg.EBPF.ConnectionsOnly {
		if l, err := link.Tracepoint("tcp", "tcp_retransmit_skb", c.objs.HandleTcpRetransmitSkb, nil); err == nil {
			c.links = append(c.links, l)
			c.probes = append(c.probes, ProbeStatus{Name: "tcp_retransmit", Mode: "tracepoint", Target: "tcp:tcp_retransmit_skb", Active: true})
		} else {
			c.logger.Warn("tracepoint tcp:tcp_retransmit_skb unavailable, falling back to kprobe/tcp_retransmit_skb", "err", err)
			if kl, kerr := link.Kprobe("tcp_retransmit_skb", c.objs.HandleKprobeTcpRetransmitSkb, nil); kerr == nil {
				c.links = append(c.links, kl)
				c.probes = append(c.probes, ProbeStatus{Name: "tcp_retransmit", Mode: "kprobe", Target: "tcp_retransmit_skb", Fallback: true, Active: true})
			} else {
				c.probes = append(c.probes, ProbeStatus{Name: "tcp_retransmit", Mode: "kprobe", Target: "tcp_retransmit_skb", Active: false, Error: kerr.Error()})
			}
		}

		c.attachRTTProbe()

		// 5. UDP DNS 探针（按配置启用）。
		if c.cfg.DNS.Enabled {
			c.attachDNSProbes()
		}
	}

	return nil
}

func (c *Collector) attachRTTProbe() {
	if c.cfg.EBPF.RTTProbeMode == "tracepoint" {
		if l, err := link.Tracepoint("tcp", "tcp_probe", c.objs.HandleTcpProbe, nil); err == nil {
			c.links = append(c.links, l)
			c.probes = append(c.probes, ProbeStatus{Name: "tcp_rtt", Mode: "tracepoint", Target: "tcp:tcp_probe", Active: true})
			return
		} else {
			c.logger.Warn("tracepoint tcp:tcp_probe unavailable, falling back to kprobe/tcp_rcv_established", "err", err)
		}
	}
	if l, err := link.Kprobe("tcp_rcv_established", c.objs.HandleTcpRcvEstablished, nil); err == nil {
		c.links = append(c.links, l)
		c.probes = append(c.probes, ProbeStatus{
			Name:     "tcp_rtt",
			Mode:     "kprobe",
			Target:   "tcp_rcv_established",
			Fallback: c.cfg.EBPF.RTTProbeMode == "tracepoint",
			Active:   true,
		})
	} else {
		c.logger.Warn("kprobe tcp_rcv_established attach failed; RTT samples disabled", "err", err)
		c.probes = append(c.probes, ProbeStatus{Name: "tcp_rtt", Mode: "kprobe", Target: "tcp_rcv_established", Active: false, Error: err.Error()})
	}
}

func (c *Collector) attachDNSProbes() {
	attachKprobe := func(name, sym string, prog *ebpf.Program) {
		if l, err := link.Kprobe(sym, prog, nil); err == nil {
			c.links = append(c.links, l)
			c.probes = append(c.probes, ProbeStatus{Name: name, Mode: "kprobe", Target: sym, Active: true})
		} else {
			c.logger.Warn("DNS probe attach failed", "probe", name, "symbol", sym, "err", err)
			c.probes = append(c.probes, ProbeStatus{Name: name, Mode: "kprobe", Target: sym, Active: false, Error: err.Error()})
		}
	}
	attachKprobe("dns_udp_send", "udp_sendmsg", c.objs.HandleUdpSendmsg)
	attachKprobe("dns_udpv6_send", "udpv6_sendmsg", c.objs.HandleUdpv6Sendmsg)
	attachKprobe("dns_udp_recv", "skb_consume_udp", c.objs.HandleSkbConsumeUdp)
}

// Probes 返回全部探针挂载状态快照。
func (c *Collector) Probes() []ProbeStatus {
	out := make([]ProbeStatus, len(c.probes))
	copy(out, c.probes)
	return out
}

// RecordQueueDrop 递增用户态队列丢弃计数。
func (c *Collector) RecordQueueDrop() {
	c.queueDrops.Add(1)
}

// ReadDropStats 读取 BPF 每 CPU drop_stats 并汇总用户态丢弃计数。
func (c *Collector) ReadDropStats() events.DropSnapshot {
	snap := events.DropSnapshot{
		BPFRingbuf:     make(map[string]uint64, events.DropPathMax-1),
		UserspaceQueue: c.queueDrops.Load(),
		DecodeErrors:   c.decodeErrors.Load(),
	}

	var perCPU []uint64
	for path := uint32(0); path < events.DropPathMax; path++ {
		if err := c.objs.DropStats.Lookup(&path, &perCPU); err != nil {
			continue
		}
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		if path == events.DropPathMapFull {
			snap.BPFMapFull = sum
		} else {
			snap.BPFRingbuf[events.DropPathName(path)] = sum
		}
		snap.TotalDropped += sum
	}
	snap.TotalDropped += snap.UserspaceQueue + snap.DecodeErrors
	return snap
}

// Run 启动 ringbuf 读取循环与周期性丢弃统计轮询，直至 ctx 取消。
func (c *Collector) Run(ctx context.Context, onEvent EventHandler, onDrops DropCallback) error {
	var wg sync.WaitGroup

	// ctx 取消时关闭 ringbuf reader，确保 ReadInto 立即返回。
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		if c.reader != nil {
			_ = c.reader.Close()
		}
	}()

	// 定期轮询内核 BPF 丢弃计数。
	if onDrops != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			interval := c.cfg.EBPF.DropPollInterval.Duration
			if interval <= 0 {
				interval = 2 * time.Second
			}
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					onDrops(c.ReadDropStats())
					return
				case <-ticker.C:
					onDrops(c.ReadDropStats())
				}
			}
		}()
	}

	var rec ringbuf.Record
	var readErr error
	for {
		err := c.reader.ReadInto(&rec)
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				break
			}
			readErr = err
			break
		}

		ev, decErr := DecodeRawEvent(rec.RawSample, c.bootOffsetNs, c.cgResolver)
		if decErr != nil {
			c.decodeErrors.Add(1)
			continue
		}
		if onEvent != nil {
			onEvent(ev)
		}
	}

	wg.Wait()
	return readErr
}

// Close 卸载全部探针并释放内核资源。
func (c *Collector) Close() error {
	var errs []error
	c.closeOnce.Do(func() {
		if c.reader != nil {
			if err := c.reader.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
				errs = append(errs, err)
			}
		}
		for i := len(c.links) - 1; i >= 0; i-- {
			if err := c.links[i].Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if err := c.objs.Close(); err != nil {
			errs = append(errs, err)
		}
	})
	return errors.Join(errs...)
}
