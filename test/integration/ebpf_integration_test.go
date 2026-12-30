//go:build integration

package integration

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kerolt/netprobe/internal/aggregator"
	"github.com/kerolt/netprobe/internal/api"
	"github.com/kerolt/netprobe/internal/bpf"
	"github.com/kerolt/netprobe/internal/cgroup"
	"github.com/kerolt/netprobe/internal/config"
	"github.com/kerolt/netprobe/internal/events"
	"github.com/kerolt/netprobe/internal/metrics"
	"github.com/kerolt/netprobe/internal/storage"
)

func TestBPFEndToEndTCPAndSlowDNS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("integration test requires root (CAP_BPF + CAP_PERFMON + netns)")
	}

	// 尝试创建隔离的 netns + veth 对；若 ip(8) 不可用则回退到本地回环。
	targetIP := "127.0.0.1"
	nsName, peerIP, cleanupNetns := setupVethNetns(t)
	if cleanupNetns != nil {
		defer cleanupNetns()
		t.Logf("using isolated netns %s with peer veth IP %s", nsName, peerIP)
		_ = peerIP
	}

	// 在高端口启动本地模拟慢 DNS 服务端（并配置给 netprobe 的 DNS.Port）。
	dnsConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock dns: %v", err)
	}
	defer dnsConn.Close()
	dnsAddr := dnsConn.LocalAddr().(*net.UDPAddr)

	go serveMockSlowDNS(dnsConn, 120*time.Millisecond)

	// 启动本地 TCP 回显服务端。
	tcpLn, err := net.Listen("tcp4", targetIP+":0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	tcpPort := uint16(tcpLn.Addr().(*net.TCPAddr).Port)

	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	dbPath := filepath.Join(t.TempDir(), "integration.db")
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.DNS.Enabled = true
	cfg.DNS.Port = uint16(dnsAddr.Port)
	cfg.DNS.CaptureQName = true
	cfg.EBPF.RTTMinInterval = config.Duration{Duration: 10 * time.Millisecond}
	cfg.Storage.Path = dbPath
	cfg.Storage.FlushInterval = config.Duration{Duration: 100 * time.Millisecond}

	store, err := storage.Open(cfg.Storage)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}

	cgResolver := cgroup.NewResolver(cgroup.DefaultMountPath)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	collector, err := bpf.NewCollector(cfg, cgResolver, logger)
	if err != nil {
		_ = store.Close()
		t.Fatalf("NewCollector failed (verifier/attach): %v", err)
	}

	exp := metrics.New(cfg.Metrics.MaxLabelGroups, "integration", "linux")
	hub := api.NewStreamHub(nil, 256)
	agg := aggregator.New(config.CompiledFilters{}, exp, store, hub)
	srv := api.NewServer(api.ServerOptions{
		Aggregator: agg,
		Store:      store,
		Metrics:    exp,
		Hub:        hub,
		Probes:     collector.Probes(),
		Kernel:     "integration",
	})

	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv.Handler()}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	colDone := make(chan error, 1)
	go func() {
		colDone <- collector.Run(ctx, agg.HandleEvent, func(s events.DropSnapshot) {
			agg.UpdateDrops(s)
		})
	}()

	// 等待探针挂载完成。
	time.Sleep(150 * time.Millisecond)

	// 1. 发起真实 TCP 往返流量（64 KiB）。
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("%s:%d", targetIP, tcpPort), 3*time.Second)
	if err != nil {
		t.Fatalf("tcp dial failed: %v", err)
	}
	payload := make([]byte, 64*1024)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	errCh := make(chan error, 1)
	go func() {
		_, werr := conn.Write(payload)
		errCh <- werr
	}()
	rxBuf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, rxBuf); err != nil {
		t.Fatalf("tcp read echo failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("tcp write failed: %v", err)
	}
	_ = conn.Close()

	// 2. 发起真实慢 UDP DNS 查询（slow.netprobe.test -> 120ms 后返回 NXDOMAIN）。
	sendMockDNSQuery(t, dnsAddr.String(), 0x4242, "slow.netprobe.test")

	// 等待 ringbuf 事件消费并刷盘到 SQLite。
	time.Sleep(500 * time.Millisecond)
	store.Flush()

	apiBase := "http://" + httpLn.Addr().String()
	myPID := uint32(os.Getpid())

	// 通过 HTTP API 校验 TCP 连接记录。
	resp, err := http.Get(fmt.Sprintf("%s/api/v1/connections?pid=%d&dst_port=%d", apiBase, myPID, tcpPort))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("query connections API failed: resp=%v err=%v", resp, err)
	}
	var connOut struct {
		Connections []storage.ConnectionRecord `json:"connections"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&connOut); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(connOut.Connections) == 0 {
		t.Fatalf("expected >= 1 TCP connection for pid=%d dst_port=%d, got 0", myPID, tcpPort)
	}
	gotConn := connOut.Connections[0]
	if gotConn.BytesTX < 65536 || gotConn.BytesRX < 65536 {
		t.Errorf("expected >= 64KiB tx/rx, got tx=%d rx=%d", gotConn.BytesTX, gotConn.BytesRX)
	}
	if gotConn.CgroupPath == "" {
		t.Errorf("expected non-empty cgroup_path")
	}

	// 通过 HTTP API 校验慢 DNS 事件记录。
	resp, err = http.Get(fmt.Sprintf("%s/api/v1/dns?pid=%d&rcode=NXDOMAIN&min_ms=80", apiBase, myPID))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("query dns API failed: resp=%v err=%v", resp, err)
	}
	var dnsOut struct {
		DNS []storage.DNSRecord `json:"dns"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&dnsOut); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(dnsOut.DNS) == 0 {
		t.Fatalf("expected >= 1 slow NXDOMAIN DNS record for pid=%d, got 0", myPID)
	}
	if dnsOut.DNS[0].QName != "slow.netprobe.test" {
		t.Errorf("DNS qname = %q, want slow.netprobe.test", dnsOut.DNS[0].QName)
	}

	// 校验 /metrics 包含关键指标序列。
	mResp, err := http.Get(apiBase + "/metrics")
	if err != nil || mResp.StatusCode != 200 {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	for _, metric := range []string{"netprobe_tcp_connections_total", "netprobe_tcp_bytes_total", "netprobe_dns_query_duration_seconds"} {
		if !strings.Contains(string(mBody), metric) {
			t.Errorf("/metrics missing %s", metric)
		}
	}

	// 正常关闭服务并验证重启后 SQLite 历史数据仍可查询。
	cancel()
	<-colDone
	_ = collector.Close()
	hub.Close()
	_ = store.Close()

	ro, err := storage.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("reopen db after shutdown: %v", err)
	}
	defer ro.Close()
	persisted, err := ro.QueryConnections(context.Background(), storage.ConnQuery{PID: myPID, DstPort: tcpPort})
	if err != nil || len(persisted) == 0 {
		t.Fatalf("expected persisted connections after restart, got (%d, %v)", len(persisted), err)
	}
}

func setupVethNetns(t *testing.T) (string, string, func()) {
	t.Helper()
	if _, err := exec.LookPath("ip"); err != nil {
		return "", "", nil
	}
	ns := fmt.Sprintf("np-int-%d", os.Getpid())
	vHost := fmt.Sprintf("npvh%d", os.Getpid()%10000)
	vPeer := fmt.Sprintf("npvp%d", os.Getpid()%10000)

	cmds := [][]string{
		{"ip", "netns", "add", ns},
		{"ip", "link", "add", vHost, "type", "veth", "peer", "name", vPeer},
		{"ip", "link", "set", vPeer, "netns", ns},
		{"ip", "addr", "add", "198.18.99.1/30", "dev", vHost},
		{"ip", "link", "set", vHost, "up"},
		{"ip", "netns", "exec", ns, "ip", "addr", "add", "198.18.99.2/30", "dev", vPeer},
		{"ip", "netns", "exec", ns, "ip", "link", "set", vPeer, "up"},
		{"ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"},
	}
	for _, c := range cmds {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			_ = exec.Command("ip", "netns", "del", ns).Run()
			_ = exec.Command("ip", "link", "del", vHost).Run()
			t.Logf("skipping veth netns setup (%v: %s)", err, strings.TrimSpace(string(out)))
			return "", "", nil
		}
	}
	return ns, "198.18.99.2", func() {
		_ = exec.Command("ip", "netns", "del", ns).Run()
		_ = exec.Command("ip", "link", "del", vHost).Run()
	}
}

func serveMockSlowDNS(pc net.PacketConn, delay time.Duration) {
	buf := make([]byte, 512)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		go func() {
			time.Sleep(delay)
			resp := make([]byte, len(req))
			copy(resp, req)
			// 设置 QR=1（响应报文）与 RCODE=3（NXDOMAIN）。
			flags := binary.BigEndian.Uint16(resp[2:4])
			flags = (flags | 0x8000) & 0xFFF0
			flags |= 3
			binary.BigEndian.PutUint16(resp[2:4], flags)
			_, _ = pc.WriteTo(resp, addr)
		}()
	}
}

func sendMockDNSQuery(t *testing.T, addr string, txid uint16, domain string) {
	t.Helper()
	var pkt []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txid)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // 标准查询，RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	pkt = append(pkt, hdr...)
	for _, label := range strings.Split(domain, ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, []byte(label)...)
	}
	pkt = append(pkt, 0, 0, 1, 0, 1) // 根标签 + QTYPE=A + QCLASS=IN

	c, err := net.DialTimeout("udp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial mock dns: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(pkt); err != nil {
		t.Fatalf("write dns query: %v", err)
	}
	resp := make([]byte, 512)
	if _, err := c.Read(resp); err != nil {
		t.Fatalf("read dns response: %v", err)
	}
}
