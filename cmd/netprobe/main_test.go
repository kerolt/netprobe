package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kerolt/netprobe/internal/config"
	"github.com/kerolt/netprobe/internal/storage"
)

func TestCLIVersionAndQueryDB(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "netprobe ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	// 写入示例数据到临时 SQLite 并通过 CLI 查询验证。
	dbPath := filepath.Join(t.TempDir(), "cli.db")
	scfg := config.Default().Storage
	scfg.Path = dbPath
	store, err := storage.Open(scfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	store.EnqueueConnection(storage.ConnectionRecord{
		ID:         "c1",
		PID:        4242,
		Comm:       "curl",
		CgroupPath: "/user.slice/test.scope",
		Family:     "ipv4",
		Protocol:   "tcp",
		Direction:  "outbound",
		SrcAddr:    "10.0.0.1",
		SrcPort:    55555,
		DstAddr:    "1.1.1.1",
		DstPort:    443,
		State:      "CLOSE",
		Status:     "closed",
		StartTime:  now.Add(-time.Second),
		EndTime:    &now,
		DurationNs: int64(time.Second),
		SRTTUs:     8000,
		BytesTX:    512,
		BytesRX:    2048,
	})
	store.EnqueueDNS(storage.DNSRecord{
		Timestamp:    now,
		PID:          4242,
		Comm:         "curl",
		CgroupPath:   "/user.slice/test.scope",
		ResolverAddr: "127.0.0.53",
		ResolverPort: 53,
		TxID:         100,
		RCode:        "NOERROR",
		DurationNs:   int64(35 * time.Millisecond),
	})
	store.Flush()
	_ = store.Close()

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"query", "--db", dbPath, "--comm", "curl", "--format", "table"}, &out, &errBuf); code != 0 {
		t.Fatalf("query exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "1.1.1.1:443") || !strings.Contains(out.String(), "curl") {
		t.Fatalf("unexpected query table output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"dns", "--db", dbPath, "--min-ms", "10", "--format", "jsonl"}, &out, &errBuf); code != 0 {
		t.Fatalf("dns exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"resolver_addr":"127.0.0.53"`) {
		t.Fatalf("unexpected dns jsonl output:\n%s", out.String())
	}
}
