package preflight

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPreflightAllPass(t *testing.T) {
	dir := t.TempDir()
	btf := filepath.Join(dir, "vmlinux")
	if err := os.WriteFile(btf, []byte("btf-data"), 0o444); err != nil {
		t.Fatal(err)
	}
	cg := filepath.Join(dir, "cgroup.controllers")
	if err := os.WriteFile(cg, []byte("cpu memory"), 0o444); err != nil {
		t.Fatal(err)
	}
	status := filepath.Join(dir, "status")
	// CAP_BPF（第 39 位）+ CAP_PERFMON（第 38 位）= 0x000000c000000000
	if err := os.WriteFile(status, []byte("Name:\tnetprobe\nCapEff:\t000000c000000000\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	traceRoot := filepath.Join(dir, "events")
	for _, tp := range []string{"sock/inet_sock_set_state", "tcp/tcp_retransmit_skb", "tcp/tcp_destroy_sock"} {
		tpDir := filepath.Join(traceRoot, tp)
		if err := os.MkdirAll(tpDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tpDir, "id"), []byte("123\n"), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	jit := filepath.Join(dir, "bpf_jit_enable")
	_ = os.WriteFile(jit, []byte("1\n"), 0o444)

	rep := Run(Options{
		KernelRelease:  "6.8.12-300.fc40.x86_64",
		BTFPath:        btf,
		TraceFSPaths:   []string{traceRoot},
		Cgroup2Path:    cg,
		ProcStatusPath: status,
		BPFJITPath:     jit,
		UnprivBPFPath:  filepath.Join(dir, "missing"),
	})
	if !rep.OK {
		t.Fatalf("expected OK=true, got report:\n%s", rep.FormatText())
	}
}

func TestPreflightFailures(t *testing.T) {
	dir := t.TempDir()
	status := filepath.Join(dir, "status")
	_ = os.WriteFile(status, []byte("CapEff:\t0000000000000000\n"), 0o444)

	rep := Run(Options{
		KernelRelease:  "5.4.0-generic",
		BTFPath:        filepath.Join(dir, "missing_btf"),
		TraceFSPaths:   []string{filepath.Join(dir, "missing_tracefs")},
		Cgroup2Path:    filepath.Join(dir, "missing_cg"),
		ProcStatusPath: status,
	})
	if rep.OK {
		t.Fatalf("expected OK=false for old kernel, missing BTF, and zero caps")
	}

	fails := 0
	for _, c := range rep.Checks {
		if c.Status == StatusFail {
			fails++
		}
	}
	if fails < 3 {
		t.Fatalf("expected >= 3 FAIL items (kernel, btf, capabilities), got %d:\n%s", fails, rep.FormatText())
	}
}

func TestParseKernelVersion(t *testing.T) {
	maj, min, err := ParseKernelVersion("7.3.11-300.fc45.x86_64")
	if err != nil || maj != 7 || min != 3 {
		t.Fatalf("ParseKernelVersion = (%d, %d, %v), want (7, 3, nil)", maj, min, err)
	}
}
