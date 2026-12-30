package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/kerolt/netprobe/internal/aggregator"
	"github.com/kerolt/netprobe/internal/storage"
)

func TestRenderFrame(t *testing.T) {
	sum := aggregator.SummarySnapshot{
		UptimeSeconds: 42,
		ActiveConns:   1,
		TotalConns:    10,
		TotalBytesTX:  2048,
		TotalBytesRX:  16384,
		TotalRetrans:  2,
		TotalDNS:      3,
		RTT:           aggregator.LatencyStats{Samples: 5, P50Ms: 1.5, P99Ms: 12.0},
		DNSLatency:    aggregator.LatencyStats{Samples: 3, P50Ms: 8.0, P99Ms: 150.0},
		TopProcesses: []aggregator.ProcessSummary{
			{Comm: "curl", CgroupPath: "/user.slice/session.scope", ActiveConns: 1, TotalConns: 5, BytesTX: 2048, BytesRX: 16384},
		},
		RecentDNS: []storage.DNSRecord{
			{Timestamp: time.Now().UTC(), PID: 123, Comm: "curl", ResolverAddr: "127.0.0.53", ResolverPort: 53, RCode: "NOERROR", DurationMs: 150.0},
		},
	}
	active := []storage.ConnectionRecord{
		{
			PID:        123,
			Comm:       "curl",
			Direction:  "outbound",
			SrcAddr:    "10.0.0.2",
			SrcPort:    50000,
			DstAddr:    "93.184.216.34",
			DstPort:    443,
			State:      "ESTABLISHED",
			SRTTUs:     12500,
			BytesTX:    2048,
			BytesRX:    16384,
			CgroupPath: "/user.slice/session.scope",
		},
	}

	frame := RenderFrame(sum, active, TopOptions{SortBy: "bytes", Interval: time.Second})
	for _, want := range []string{"ACTIVE CONNECTIONS", "curl", "93.184.216.34:443", "TOP PROCESSES", "RECENT DNS", "127.0.0.53:53"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame missing %q:\n%s", want, frame)
		}
	}
}
