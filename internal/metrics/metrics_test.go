package metrics

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kerolt/netprobe/internal/events"
)

func TestMetricsNamesAndCardinalityCap(t *testing.T) {
	exp := New(2, "test-1.0", "7.3.11")

	exp.IncEvent("tcp_state")
	exp.IncConnection("outbound", "established", "curl", "session-1.scope")
	exp.AddActiveConnection("outbound", "curl", "session-1.scope", 1)
	exp.ObserveHandshake("outbound", "curl", "session-1.scope", 0.015)
	exp.ObserveRTT("curl", "session-1.scope", 0.012)
	exp.AddRetransmits("curl", "session-1.scope", 3)
	exp.AddBytes("tx", "curl", "session-1.scope", 2048)
	exp.ObserveDNS("NOERROR", "127.0.0.53", "dig", "session-2.scope", 0.008)

	// 第 3 组不同的 (comm, cgroup) 应被折叠为 (_other, _other)。
	exp.AddBytes("rx", "overflow-proc", "overflow.scope", 4096)

	// 按单调递增方式更新丢弃快照。
	exp.UpdateDrops(events.DropSnapshot{
		BPFRingbuf:     map[string]uint64{"tcp_rtt": 5},
		BPFMapFull:     2,
		UserspaceQueue: 1,
	})
	exp.UpdateDrops(events.DropSnapshot{
		BPFRingbuf:     map[string]uint64{"tcp_rtt": 8},
		BPFMapFull:     2,
		UserspaceQueue: 3,
	})

	rec := httptest.NewRecorder()
	exp.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()

	required := []string{
		"netprobe_tcp_connections_total",
		"netprobe_tcp_active_connections",
		"netprobe_tcp_handshake_duration_seconds",
		"netprobe_tcp_rtt_seconds",
		"netprobe_tcp_retransmits_total",
		"netprobe_tcp_bytes_total",
		"netprobe_dns_queries_total",
		"netprobe_dns_query_duration_seconds",
		"netprobe_events_total",
		"netprobe_events_dropped_total",
		"netprobe_build_info",
	}
	for _, name := range required {
		if !strings.Contains(body, name) {
			t.Errorf("missing expected metric %q in /metrics output", name)
		}
	}

	if !strings.Contains(body, fmt.Sprintf(`cgroup="%s",comm="%s"`, otherLabel, otherLabel)) {
		t.Errorf("expected cardinality cap to collapse 3rd group into _other; body:\n%s", body)
	}
	if strings.Contains(body, "overflow-proc") {
		t.Errorf("overflow-proc should have been collapsed into _other")
	}
	if !strings.Contains(body, `netprobe_events_dropped_total{path="tcp_rtt",source="bpf_ringbuf"} 8`) {
		t.Errorf("expected cumulative tcp_rtt drops = 8; body:\n%s", body)
	}
}
