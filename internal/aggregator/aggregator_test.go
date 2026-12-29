package aggregator

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/kerolt/netprobe/internal/config"
	"github.com/kerolt/netprobe/internal/events"
	"github.com/kerolt/netprobe/internal/metrics"
	"github.com/kerolt/netprobe/internal/storage"
)

func TestAggregatorTCPLifecycleAndDNS(t *testing.T) {
	scfg := config.Default().Storage
	scfg.Path = ":memory:"
	store, err := storage.Open(scfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	exp := metrics.New(100, "test", "7.3.11")
	agg := New(config.CompiledFilters{}, exp, store, nil)

	base := time.Now().UTC().Add(-2 * time.Second)
	src := netip.MustParseAddr("10.0.0.10")
	dst := netip.MustParseAddr("93.184.216.34")
	const sock uint64 = 0xffff0001

	// 1. 主动建连 SYN_SENT
	agg.HandleEvent(events.Event{
		Kind: events.EventTCPState,
		TCP: &events.TCPEvent{
			Type:         events.EventTCPState,
			TypeName:     "tcp_state",
			Timestamp:    base,
			KtimeNs:      1_000_000_000,
			StartNs:      1_000_000_000,
			SockPtr:      sock,
			PID:          555,
			TID:          555,
			Comm:         "curl",
			CgroupID:     10,
			CgroupPath:   "/system.slice/demo.service",
			Family:       "ipv4",
			Protocol:     "tcp",
			Direction:    "outbound",
			SrcAddr:      src,
			SrcPort:      44000,
			DstAddr:      dst,
			DstPort:      443,
			OldState:     events.TCPClose,
			NewState:     events.TCPSynSent,
			NewStateName: "SYN_SENT",
		},
	})

	// 2. 经 15ms 握手进入 ESTABLISHED
	agg.HandleEvent(events.Event{
		Kind: events.EventTCPState,
		TCP: &events.TCPEvent{
			Type:         events.EventTCPState,
			TypeName:     "tcp_state",
			Timestamp:    base.Add(15 * time.Millisecond),
			KtimeNs:      1_015_000_000,
			StartNs:      1_000_000_000,
			SockPtr:      sock,
			PID:          555,
			Comm:         "curl",
			CgroupID:     10,
			CgroupPath:   "/system.slice/demo.service",
			Family:       "ipv4",
			Protocol:     "tcp",
			Direction:    "outbound",
			SrcAddr:      src,
			SrcPort:      44000,
			DstAddr:      dst,
			DstPort:      443,
			OldState:     events.TCPSynSent,
			NewState:     events.TCPEstablished,
			NewStateName: "ESTABLISHED",
			SRTTUs:       14000,
		},
	})

	// 3. RTT 采样与流量增长
	agg.HandleEvent(events.Event{
		Kind: events.EventTCPRTT,
		TCP: &events.TCPEvent{
			Type:         events.EventTCPRTT,
			TypeName:     "tcp_rtt",
			Timestamp:    base.Add(120 * time.Millisecond),
			KtimeNs:      1_120_000_000,
			StartNs:      1_000_000_000,
			SockPtr:      sock,
			PID:          555,
			Comm:         "curl",
			CgroupPath:   "/system.slice/demo.service",
			Family:       "ipv4",
			Protocol:     "tcp",
			Direction:    "outbound",
			SrcAddr:      src,
			SrcPort:      44000,
			DstAddr:      dst,
			DstPort:      443,
			NewState:     events.TCPEstablished,
			NewStateName: "ESTABLISHED",
			SRTTUs:       22000,
			BytesTX:      1000,
			BytesRX:      5000,
		},
	})

	// 4. 发生 TCP 重传
	agg.HandleEvent(events.Event{
		Kind: events.EventTCPRetransmit,
		TCP: &events.TCPEvent{
			Type:         events.EventTCPRetransmit,
			TypeName:     "tcp_retransmit",
			Timestamp:    base.Add(200 * time.Millisecond),
			KtimeNs:      1_200_000_000,
			SockPtr:      sock,
			PID:          555,
			Comm:         "curl",
			CgroupPath:   "/system.slice/demo.service",
			Family:       "ipv4",
			Protocol:     "tcp",
			Direction:    "outbound",
			SrcAddr:      src,
			SrcPort:      44000,
			DstAddr:      dst,
			DstPort:      443,
			NewState:     events.TCPEstablished,
			NewStateName: "ESTABLISHED",
			RetransCount: 1,
		},
	})

	active := agg.ActiveConnections(ActiveFilter{Comm: "curl", SortBy: "bytes"})
	if len(active) != 1 || active[0].BytesRX != 5000 || active[0].Retransmits != 1 {
		t.Fatalf("unexpected active connections: %+v", active)
	}

	// 5. 关闭连接并上报最终字节数
	agg.HandleEvent(events.Event{
		Kind: events.EventTCPClose,
		TCP: &events.TCPEvent{
			Type:         events.EventTCPClose,
			TypeName:     "tcp_close",
			Timestamp:    base.Add(500 * time.Millisecond),
			KtimeNs:      1_500_000_000,
			StartNs:      1_000_000_000,
			SockPtr:      sock,
			PID:          555,
			Comm:         "curl",
			CgroupPath:   "/system.slice/demo.service",
			Family:       "ipv4",
			Protocol:     "tcp",
			Direction:    "outbound",
			SrcAddr:      src,
			SrcPort:      44000,
			DstAddr:      dst,
			DstPort:      443,
			NewState:     events.TCPClose,
			NewStateName: "CLOSE",
			BytesTX:      1500,
			BytesRX:      9000,
		},
	})

	// 6. 主动建连失败（SYN_SENT -> CLOSE，错误码 ECONNREFUSED）
	agg.HandleEvent(events.Event{
		Kind: events.EventTCPClose,
		TCP: &events.TCPEvent{
			Type:         events.EventTCPClose,
			TypeName:     "tcp_close",
			Timestamp:    base.Add(600 * time.Millisecond),
			SockPtr:      0xffff0002,
			PID:          556,
			Comm:         "curl",
			CgroupPath:   "/system.slice/demo.service",
			Family:       "ipv4",
			Protocol:     "tcp",
			Direction:    "outbound",
			SrcAddr:      src,
			SrcPort:      44001,
			DstAddr:      dst,
			DstPort:      8443,
			OldState:     events.TCPSynSent,
			NewState:     events.TCPClose,
			NewStateName: "CLOSE",
			Errno:        111,
		},
	})

	// 7. 慢 DNS 查询
	agg.HandleEvent(events.Event{
		Kind: events.EventDNS,
		DNS: &events.DNSEvent{
			TypeName:     "dns",
			Timestamp:    base.Add(700 * time.Millisecond),
			PID:          555,
			Comm:         "curl",
			CgroupPath:   "/system.slice/demo.service",
			Family:       "ipv4",
			Protocol:     "udp",
			ResolverAddr: netip.MustParseAddr("127.0.0.53"),
			ResolverPort: 53,
			TxID:         77,
			RCode:        "NOERROR",
			RCodeNum:     0,
			DurationNs:   180_000_000,
			DurationMs:   180.0,
		},
	})

	store.Flush()

	sum := agg.Summary(5)
	if sum.ActiveConns != 0 {
		t.Fatalf("ActiveConns = %d, want 0", sum.ActiveConns)
	}
	if sum.TotalBytesTX != 1500 || sum.TotalBytesRX != 9000 {
		t.Fatalf("TotalBytes = (%d, %d), want (1500, 9000)", sum.TotalBytesTX, sum.TotalBytesRX)
	}
	if sum.TotalRetrans != 1 || sum.FailedConns != 1 || sum.TotalDNS != 1 {
		t.Fatalf("unexpected summary counts: %+v", sum)
	}
	if sum.RTT.Samples < 2 || sum.DNSLatency.P50Ms != 180.0 {
		t.Fatalf("unexpected latency stats: rtt=%+v dns=%+v", sum.RTT, sum.DNSLatency)
	}

	conns, err := store.QueryConnections(context.Background(), storage.ConnQuery{Limit: 10})
	if err != nil || len(conns) != 2 {
		t.Fatalf("stored conns = (%d, %v), want 2", len(conns), err)
	}
}

func TestAggregatorConcurrentRace(t *testing.T) {
	agg := New(config.CompiledFilters{}, metrics.New(50, "test", "7.3.11"), nil, nil)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				sk := uint64(worker*1000 + i)
				agg.HandleEvent(events.Event{
					Kind: events.EventTCPAccept,
					TCP: &events.TCPEvent{
						Type:         events.EventTCPAccept,
						TypeName:     "tcp_accept",
						Timestamp:    time.Now().UTC(),
						SockPtr:      sk,
						PID:          uint32(100 + worker),
						Comm:         "srv",
						CgroupPath:   "/system.slice/srv.service",
						Family:       "ipv4",
						Protocol:     "tcp",
						Direction:    "inbound",
						SrcAddr:      netip.MustParseAddr("127.0.0.1"),
						SrcPort:      8080,
						DstAddr:      netip.MustParseAddr("127.0.0.1"),
						DstPort:      uint16(30000 + i),
						NewState:     events.TCPEstablished,
						NewStateName: "ESTABLISHED",
						SRTTUs:       500,
						BytesTX:      uint64(i * 10),
					},
				})
				if i%10 == 0 {
					_ = agg.Summary(5)
					_ = agg.ActiveConnections(ActiveFilter{Limit: 10})
				}
			}
		}(g)
	}
	wg.Wait()
	if got := agg.Summary(10).ActiveConns; got != 400 {
		t.Fatalf("ActiveConns = %d, want 400", got)
	}
}
