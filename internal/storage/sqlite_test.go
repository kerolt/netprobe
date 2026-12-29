package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/kerolt/netprobe/internal/config"
)

func TestStorePersistReopenQueryAndCleanup(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "netprobe.db")
	cfg := config.Default().Storage
	cfg.Path = dbPath
	cfg.Retention = config.Duration{Duration: time.Hour}
	cfg.FlushInterval = config.Duration{Duration: 50 * time.Millisecond}
	cfg.MaxConnections = 100
	cfg.MaxDNSQueries = 100

	store, err := Open(cfg)
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	oldTime := now.Add(-2 * time.Hour)

	c1End := now.Add(-1 * time.Minute)
	c2End := oldTime
	store.EnqueueConnection(ConnectionRecord{
		ID:          "conn-recent",
		SockPtr:     0x1001,
		PID:         1001,
		TID:         1001,
		Comm:        "curl",
		CgroupID:    42,
		CgroupPath:  "/system.slice/app.service",
		Family:      "ipv4",
		Protocol:    "tcp",
		Direction:   "outbound",
		SrcAddr:     "10.0.0.2",
		SrcPort:     50000,
		DstAddr:     "10.10.1.5",
		DstPort:     443,
		State:       "CLOSE",
		Status:      "closed",
		StartTime:   c1End.Add(-200 * time.Millisecond),
		EndTime:     &c1End,
		DurationNs:  int64(200 * time.Millisecond),
		HandshakeNs: int64(12 * time.Millisecond),
		SRTTUs:      11500,
		Retransmits: 1,
		BytesTX:     1024,
		BytesRX:     8192,
	})
	store.EnqueueConnection(ConnectionRecord{
		ID:         "conn-expired",
		SockPtr:    0x1002,
		PID:        2002,
		TID:        2002,
		Comm:       "wget",
		CgroupID:   43,
		CgroupPath: "/user.slice/session.scope",
		Family:     "ipv4",
		Protocol:   "tcp",
		Direction:  "outbound",
		SrcAddr:    "10.0.0.2",
		SrcPort:    50001,
		DstAddr:    "8.8.8.8",
		DstPort:    80,
		State:      "CLOSE",
		Status:     "failed",
		Errno:      111,
		StartTime:  c2End.Add(-50 * time.Millisecond),
		EndTime:    &c2End,
		DurationNs: int64(50 * time.Millisecond),
	})

	store.EnqueueDNS(DNSRecord{
		Timestamp:    now.Add(-30 * time.Second),
		PID:          1001,
		TID:          1001,
		Comm:         "curl",
		CgroupID:     42,
		CgroupPath:   "/system.slice/app.service",
		ResolverAddr: "127.0.0.53",
		ResolverPort: 53,
		TxID:         1234,
		RCode:        "NXDOMAIN",
		RCodeNum:     3,
		DurationNs:   int64(250 * time.Millisecond),
		QType:        "A",
		QName:        "slow.example.invalid",
	})
	store.EnqueueDNS(DNSRecord{
		Timestamp:    oldTime,
		PID:          2002,
		TID:          2002,
		Comm:         "dig",
		CgroupID:     43,
		CgroupPath:   "/user.slice/session.scope",
		ResolverAddr: "1.1.1.1",
		ResolverPort: 53,
		TxID:         4321,
		RCode:        "NOERROR",
		RCodeNum:     0,
		DurationNs:   int64(5 * time.Millisecond),
	})

	store.Flush()

	// 清理前校验组合条件查询。
	ctx := context.Background()
	conns, err := store.QueryConnections(ctx, ConnQuery{
		Comm:    "curl",
		Cgroup:  "app.service",
		DstPort: 443,
		DstAddr: "10.10.0.0/16",
	})
	if err != nil {
		t.Fatalf("QueryConnections failed: %v", err)
	}
	if len(conns) != 1 || conns[0].ID != "conn-recent" || conns[0].Retransmits != 1 {
		t.Fatalf("unexpected QueryConnections result: %+v", conns)
	}

	dnsList, err := store.QueryDNS(ctx, DNSQuery{
		RCode:         "NXDOMAIN",
		MinDurationMs: 100,
	})
	if err != nil {
		t.Fatalf("QueryDNS failed: %v", err)
	}
	if len(dnsList) != 1 || dnsList[0].QName != "slow.example.invalid" {
		t.Fatalf("unexpected QueryDNS result: %+v", dnsList)
	}

	// 执行 TTL 清理：应删除 2 小时前的过期记录。
	deleted, err := store.Cleanup(now)
	if err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("Cleanup deleted = %d, want 2", deleted)
	}

	// 关闭后以只读模式重新打开，验证服务重启后历史数据持久可读。
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	ro, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly failed: %v", err)
	}
	defer ro.Close()

	afterConns, err := ro.QueryConnections(ctx, ConnQuery{Limit: 10})
	if err != nil || len(afterConns) != 1 || afterConns[0].ID != "conn-recent" {
		t.Fatalf("after reopen QueryConnections = (%+v, %v), want 1 conn-recent", afterConns, err)
	}
	afterDNS, err := ro.QueryDNS(ctx, DNSQuery{Limit: 10})
	if err != nil || len(afterDNS) != 1 || afterDNS[0].RCode != "NXDOMAIN" {
		t.Fatalf("after reopen QueryDNS = (%+v, %v), want 1 NXDOMAIN", afterDNS, err)
	}
}
