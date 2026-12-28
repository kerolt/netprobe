package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultValid(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() failed: %v", err)
	}
}

func TestLoadYAMLAndValidate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "netprobe.yaml")
	content := `
listen_addr: "0.0.0.0:9200"
log_level: "debug"
ebpf:
  ringbuf_bytes: 2097152
  max_conn_entries: 16384
  rtt_probe_mode: "tracepoint"
  rtt_min_interval: "50ms"
dns:
  enabled: true
  port: 5353
  capture_qname: true
filters:
  pids: [100, 200]
  ports: [80, 443]
  cidrs: ["10.0.0.0/8", "fd00::/8"]
  sample_rate: 0.5
storage:
  path: ":memory:"
  retention: "12h"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.ListenAddr != "0.0.0.0:9200" {
		t.Fatalf("ListenAddr = %q, want 0.0.0.0:9200", cfg.ListenAddr)
	}
	if cfg.EBPF.RTTMinInterval.Duration != 50*time.Millisecond {
		t.Fatalf("RTTMinInterval = %v, want 50ms", cfg.EBPF.RTTMinInterval.Duration)
	}
	if cfg.DNS.Port != 5353 || !cfg.DNS.CaptureQName {
		t.Fatalf("unexpected DNS config: %+v", cfg.DNS)
	}
	if cfg.Storage.Retention.Duration != 12*time.Hour {
		t.Fatalf("Retention = %v, want 12h", cfg.Storage.Retention.Duration)
	}
}

func TestValidateErrors(t *testing.T) {
	cfg := Default()
	cfg.EBPF.RingbufBytes = 12345
	cfg.EBPF.RTTProbeMode = "invalid"
	cfg.Filters.SampleRate = 1.5
	cfg.Filters.CIDRs = []string{"not-a-cidr"}
	cfg.DNS.Port = 0

	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error, got nil")
	}
}

func TestCompiledFiltersMatch(t *testing.T) {
	fc := FilterConfig{
		PIDs:        []uint32{42},
		CgroupPaths: []string{"/kubepods.slice"},
		Ports:       []uint16{443},
		CIDRs:       []string{"10.10.0.0/16", "2001:db8::/32"},
	}
	cf, err := fc.Compile()
	if err != nil {
		t.Fatal(err)
	}

	s4 := netip.MustParseAddr("192.168.1.5")
	d4 := netip.MustParseAddr("10.10.2.3")
	if !cf.Match(42, "/kubepods.slice/pod1", 51000, 443, s4, d4) {
		t.Fatal("expected match for valid IPv4 tuple")
	}
	if cf.Match(99, "/kubepods.slice/pod1", 51000, 443, s4, d4) {
		t.Fatal("expected mismatch for wrong PID")
	}
	if cf.Match(42, "/system.slice/sshd.service", 51000, 443, s4, d4) {
		t.Fatal("expected mismatch for wrong cgroup")
	}
	if cf.Match(42, "/kubepods.slice/pod1", 51000, 80, s4, d4) {
		t.Fatal("expected mismatch for wrong port")
	}
	if cf.Match(42, "/kubepods.slice/pod1", 51000, 443, s4, netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("expected mismatch for non-matching CIDR")
	}

	d6 := netip.MustParseAddr("2001:db8::1")
	if !cf.Match(42, "/kubepods.slice/pod1", 51000, 443, netip.MustParseAddr("::1"), d6) {
		t.Fatal("expected match for IPv6 CIDR")
	}
}
