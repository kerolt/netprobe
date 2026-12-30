package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/kerolt/netprobe/internal/aggregator"
	"github.com/kerolt/netprobe/internal/bpf"
	"github.com/kerolt/netprobe/internal/config"
	"github.com/kerolt/netprobe/internal/events"
	"github.com/kerolt/netprobe/internal/metrics"
	"github.com/kerolt/netprobe/internal/storage"
)

func TestAPIServerEndpointsAndStreaming(t *testing.T) {
	scfg := config.Default().Storage
	scfg.Path = ":memory:"
	store, err := storage.Open(scfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var jsonlBuf bytes.Buffer
	hub := NewStreamHub(&jsonlBuf, 64)
	exp := metrics.New(100, "test", "7.3.11")
	agg := aggregator.New(config.CompiledFilters{}, exp, store, hub)

	now := time.Now().UTC()
	// 活跃连接
	agg.HandleEvent(events.Event{
		Kind: events.EventTCPAccept,
		TCP: &events.TCPEvent{
			Type:         events.EventTCPAccept,
			TypeName:     "tcp_accept",
			Timestamp:    now,
			SockPtr:      0xaa01,
			PID:          101,
			Comm:         "nginx",
			CgroupPath:   "/system.slice/nginx.service",
			Family:       "ipv4",
			Protocol:     "tcp",
			Direction:    "inbound",
			SrcAddr:      netip.MustParseAddr("10.0.0.1"),
			SrcPort:      80,
			DstAddr:      netip.MustParseAddr("10.0.0.50"),
			DstPort:      52000,
			NewState:     events.TCPEstablished,
			NewStateName: "ESTABLISHED",
			SRTTUs:       3500,
			BytesTX:      2048,
		},
	})
	// 已关闭连接 -> 写入 SQLite 历史表
	agg.HandleEvent(events.Event{
		Kind: events.EventTCPClose,
		TCP: &events.TCPEvent{
			Type:         events.EventTCPClose,
			TypeName:     "tcp_close",
			Timestamp:    now,
			SockPtr:      0xaa02,
			PID:          202,
			Comm:         "curl",
			CgroupPath:   "/user.slice/session.scope",
			Family:       "ipv4",
			Protocol:     "tcp",
			Direction:    "outbound",
			SrcAddr:      netip.MustParseAddr("10.0.0.1"),
			SrcPort:      51111,
			DstAddr:      netip.MustParseAddr("1.1.1.1"),
			DstPort:      443,
			NewState:     events.TCPClose,
			NewStateName: "CLOSE",
			BytesTX:      512,
			BytesRX:      4096,
		},
	})
	// DNS 查询 -> 写入 SQLite 历史表
	agg.HandleEvent(events.Event{
		Kind: events.EventDNS,
		DNS: &events.DNSEvent{
			TypeName:     "dns",
			Timestamp:    now,
			PID:          202,
			Comm:         "curl",
			CgroupPath:   "/user.slice/session.scope",
			Family:       "ipv4",
			Protocol:     "udp",
			ResolverAddr: netip.MustParseAddr("127.0.0.53"),
			ResolverPort: 53,
			TxID:         99,
			RCode:        "NOERROR",
			RCodeNum:     0,
			DurationNs:   45_000_000,
			DurationMs:   45.0,
		},
	})
	store.Flush()

	srv := NewServer(ServerOptions{
		Aggregator: agg,
		Store:      store,
		Metrics:    exp,
		Hub:        hub,
		Probes: []bpf.ProbeStatus{
			{Name: "tcp_state", Mode: "tracepoint", Target: "sock:inet_sock_set_state", Active: true},
		},
		Kernel: "7.3.11-test",
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. 只读 HTML 汇总页
	resp, err := http.Get(ts.URL + "/")
	if err != nil || resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("GET / failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 2. /healthz
	resp, err = http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	resp.Body.Close()

	// 3. /metrics
	resp, err = http.Get(ts.URL + "/metrics")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	resp.Body.Close()

	// 4. /api/v1/summary
	resp, err = http.Get(ts.URL + "/api/v1/summary")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /api/v1/summary failed: %v", err)
	}
	var sum aggregator.SummarySnapshot
	if err := json.NewDecoder(resp.Body).Decode(&sum); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if sum.ActiveConns != 1 || sum.TotalDNS != 1 {
		t.Fatalf("unexpected summary: active=%d dns=%d", sum.ActiveConns, sum.TotalDNS)
	}

	// 5. /api/v1/connections/active
	resp, err = http.Get(ts.URL + "/api/v1/connections/active?comm=nginx")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /api/v1/connections/active failed: %v", err)
	}
	var actBody struct {
		Count int `json:"count"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&actBody)
	resp.Body.Close()
	if actBody.Count != 1 {
		t.Fatalf("active count = %d, want 1", actBody.Count)
	}

	// 6. /api/v1/connections（历史连接）
	resp, err = http.Get(ts.URL + "/api/v1/connections?comm=curl&dst_port=443&from=5m")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /api/v1/connections failed: %v", err)
	}
	var histBody struct {
		Count int `json:"count"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&histBody)
	resp.Body.Close()
	if histBody.Count != 1 {
		t.Fatalf("historical conn count = %d, want 1", histBody.Count)
	}

	// 7. /api/v1/dns
	resp, err = http.Get(ts.URL + "/api/v1/dns?min_ms=10")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /api/v1/dns failed: %v", err)
	}
	var dnsBody struct {
		Count int `json:"count"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&dnsBody)
	resp.Body.Close()
	if dnsBody.Count != 1 {
		t.Fatalf("dns count = %d, want 1", dnsBody.Count)
	}

	// 8. 非法查询参数返回 400
	resp, err = http.Get(ts.URL + "/api/v1/connections?dst_port=99999")
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid dst_port, got %v / %v", resp, err)
	}
	resp.Body.Close()

	// 9. /api/v1/events/stream 实时 NDJSON 流
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events/stream?type=dns", nil)
	streamResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("stream request failed: %v", err)
	}
	defer streamResp.Body.Close()

	// 订阅建立后发布一条 DNS 事件。
	go func() {
		time.Sleep(50 * time.Millisecond)
		hub.Publish(events.Event{
			Kind: events.EventDNS,
			DNS: &events.DNSEvent{
				TypeName:     "dns",
				Timestamp:    time.Now().UTC(),
				PID:          303,
				Comm:         "dig",
				ResolverAddr: netip.MustParseAddr("1.1.1.1"),
				ResolverPort: 53,
				RCode:        "NOERROR",
			},
		})
	}()

	sc := bufio.NewScanner(streamResp.Body)
	if !sc.Scan() {
		t.Fatalf("expected NDJSON line from stream, got EOF / err=%v", sc.Err())
	}
	if !strings.Contains(sc.Text(), `"comm":"dig"`) {
		t.Fatalf("unexpected streamed JSONL line: %s", sc.Text())
	}

	hub.Close()
	if strings.Count(jsonlBuf.String(), "\n") < 3 {
		t.Fatalf("expected >= 3 JSONL lines written to file sink, got:\n%s", jsonlBuf.String())
	}
}
