package preflight

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type Status string

const (
	StatusPass Status = "PASS"
	StatusWarn Status = "WARN"
	StatusFail Status = "FAIL"
)

type CheckResult struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type Report struct {
	Kernel string        `json:"kernel"`
	OK     bool          `json:"ok"`
	Checks []CheckResult `json:"checks"`
}

// Options 配置环境自检使用的系统路径（单元测试中可替换）。
type Options struct {
	KernelRelease   string
	BTFPath         string
	TraceFSPaths    []string
	KallsymsPath    string
	Cgroup2Path     string
	ProcStatusPath  string
	BPFJITPath      string
	UnprivBPFPath   string
	DisableDNS      bool
	ConnectionsOnly bool
	RTTProbeMode    string
}

func DefaultOptions() Options {
	return Options{
		BTFPath:        "/sys/kernel/btf/vmlinux",
		TraceFSPaths:   []string{"/sys/kernel/tracing/events", "/sys/kernel/debug/tracing/events"},
		KallsymsPath:   "/proc/kallsyms",
		Cgroup2Path:    "/sys/fs/cgroup/cgroup.controllers",
		ProcStatusPath: "/proc/self/status",
		BPFJITPath:     "/proc/sys/net/core/bpf_jit_enable",
		UnprivBPFPath:  "/proc/sys/kernel/unprivileged_bpf_disabled",
		RTTProbeMode:   "kprobe",
	}
}

// Run 执行全部宿主机兼容性检查并返回结构化报告。
func Run(opts Options) Report {
	def := DefaultOptions()
	if opts.BTFPath == "" {
		opts.BTFPath = def.BTFPath
	}
	if len(opts.TraceFSPaths) == 0 {
		opts.TraceFSPaths = def.TraceFSPaths
	}
	if opts.KallsymsPath == "" {
		opts.KallsymsPath = def.KallsymsPath
	}
	if opts.Cgroup2Path == "" {
		opts.Cgroup2Path = def.Cgroup2Path
	}
	if opts.ProcStatusPath == "" {
		opts.ProcStatusPath = def.ProcStatusPath
	}
	if opts.BPFJITPath == "" {
		opts.BPFJITPath = def.BPFJITPath
	}
	if opts.UnprivBPFPath == "" {
		opts.UnprivBPFPath = def.UnprivBPFPath
	}
	if opts.RTTProbeMode == "" {
		opts.RTTProbeMode = def.RTTProbeMode
	}

	release := opts.KernelRelease
	if release == "" {
		release = readKernelRelease()
	}

	rep := Report{
		Kernel: release,
		OK:     true,
	}

	rep.Checks = append(rep.Checks,
		checkKernelVersion(release),
		checkBTF(opts.BTFPath),
		checkCapabilities(opts.ProcStatusPath),
		checkCgroup2(opts.Cgroup2Path),
		checkTracepoints(opts),
		checkBPFSysctl(opts.BPFJITPath, opts.UnprivBPFPath),
	)

	for _, c := range rep.Checks {
		if c.Status == StatusFail {
			rep.OK = false
		}
	}
	return rep
}

// FormatText 将自检报告格式化为可读文本。
func (r Report) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "netprobe self-check (kernel: %s)\n", r.Kernel)
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "[%-4s] %-18s %s\n", c.Status, c.Name, c.Detail)
		if c.Hint != "" {
			fmt.Fprintf(&b, "       hint: %s\n", c.Hint)
		}
	}
	if r.OK {
		b.WriteString("Result: READY\n")
	} else {
		b.WriteString("Result: NOT READY (fix FAIL items above)\n")
	}
	return b.String()
}

func readKernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "unknown"
	}
	n := bytes.IndexByte(u.Release[:], 0)
	if n < 0 {
		n = len(u.Release)
	}
	return string(u.Release[:n])
}

// ParseKernelVersion 从内核发行版本串（如 "7.3.11-300.fc45.x86_64"）解析主次版本号。
func ParseKernelVersion(rel string) (int, int, error) {
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("cannot parse kernel version %q", rel)
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, err
	}
	minStr := parts[1]
	for i := 0; i < len(minStr); i++ {
		if minStr[i] < '0' || minStr[i] > '9' {
			minStr = minStr[:i]
			break
		}
	}
	min, err := strconv.Atoi(minStr)
	if err != nil {
		return 0, 0, err
	}
	return maj, min, nil
}

func checkKernelVersion(rel string) CheckResult {
	maj, min, err := ParseKernelVersion(rel)
	if err != nil {
		return CheckResult{
			Name:   "kernel_version",
			Status: StatusWarn,
			Detail: fmt.Sprintf("unable to parse kernel version %q", rel),
		}
	}
	if maj < 5 || (maj == 5 && min < 8) {
		return CheckResult{
			Name:   "kernel_version",
			Status: StatusFail,
			Detail: fmt.Sprintf("kernel %s is below minimum 5.8 (BPF ringbuf required)", rel),
			Hint:   "upgrade to Linux kernel >= 5.8 (5.15+ recommended)",
		}
	}
	if maj == 5 && min < 15 {
		return CheckResult{
			Name:   "kernel_version",
			Status: StatusWarn,
			Detail: fmt.Sprintf("kernel %s meets minimum 5.8, but >= 5.15 is recommended", rel),
		}
	}
	return CheckResult{
		Name:   "kernel_version",
		Status: StatusPass,
		Detail: fmt.Sprintf("kernel %s (>= 5.8)", rel),
	}
}

func checkBTF(path string) CheckResult {
	fi, err := os.Stat(path)
	if err != nil {
		return CheckResult{
			Name:   "btf",
			Status: StatusFail,
			Detail: fmt.Sprintf("%s is missing or unreadable: %v", path, err),
			Hint:   "enable CONFIG_DEBUG_INFO_BTF=y in the kernel",
		}
	}
	if fi.Size() == 0 {
		return CheckResult{
			Name:   "btf",
			Status: StatusFail,
			Detail: fmt.Sprintf("%s is empty", path),
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return CheckResult{
			Name:   "btf",
			Status: StatusFail,
			Detail: fmt.Sprintf("cannot open %s: %v", path, err),
		}
	}
	_ = f.Close()
	return CheckResult{
		Name:   "btf",
		Status: StatusPass,
		Detail: fmt.Sprintf("%s readable (%d bytes)", path, fi.Size()),
	}
}

func checkCapabilities(procStatusPath string) CheckResult {
	capEff, err := readCapEff(procStatusPath)
	if err != nil {
		return CheckResult{
			Name:   "capabilities",
			Status: StatusFail,
			Detail: fmt.Sprintf("failed to read %s: %v", procStatusPath, err),
		}
	}
	const (
		capSysAdmin = uint64(1) << 21
		capPerfmon  = uint64(1) << 38
		capBPF      = uint64(1) << 39
	)
	hasSysAdmin := (capEff & capSysAdmin) != 0
	hasBPF := (capEff & capBPF) != 0
	hasPerfmon := (capEff & capPerfmon) != 0

	if hasSysAdmin {
		return CheckResult{
			Name:   "capabilities",
			Status: StatusPass,
			Detail: "CAP_SYS_ADMIN present",
		}
	}
	if hasBPF && hasPerfmon {
		return CheckResult{
			Name:   "capabilities",
			Status: StatusPass,
			Detail: "CAP_BPF and CAP_PERFMON present",
		}
	}
	var missing []string
	if !hasBPF {
		missing = append(missing, "CAP_BPF")
	}
	if !hasPerfmon {
		missing = append(missing, "CAP_PERFMON")
	}
	return CheckResult{
		Name:   "capabilities",
		Status: StatusFail,
		Detail: fmt.Sprintf("missing required capabilities: %s (CapEff=0x%x)", strings.Join(missing, ", "), capEff),
		Hint:   "run as root or grant CAP_BPF,CAP_PERFMON,CAP_DAC_READ_SEARCH via systemd/setcap",
	}
}

func readCapEff(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "CapEff:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			return strconv.ParseUint(val, 16, 64)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("CapEff line not found in %s", path)
}

func checkCgroup2(path string) CheckResult {
	if _, err := os.Stat(path); err != nil {
		return CheckResult{
			Name:   "cgroup_v2",
			Status: StatusWarn,
			Detail: fmt.Sprintf("%s unavailable (%v); cgroup paths will fall back to numeric IDs", path, err),
			Hint:   "mount cgroup2 on /sys/fs/cgroup for cgroup path and container resolution",
		}
	}
	return CheckResult{
		Name:   "cgroup_v2",
		Status: StatusPass,
		Detail: "cgroup v2 hierarchy available at " + filepath.Dir(path),
	}
}

func checkTracepoints(opts Options) CheckResult {
	requiredTP := []string{
		"sock/inet_sock_set_state",
		"tcp/tcp_retransmit_skb",
		"tcp/tcp_destroy_sock",
	}
	if opts.RTTProbeMode == "tracepoint" && !opts.ConnectionsOnly {
		requiredTP = append(requiredTP, "tcp/tcp_probe")
	}

	var traceRoot string
	for _, p := range opts.TraceFSPaths {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			traceRoot = p
			break
		}
	}

	if traceRoot == "" {
		return CheckResult{
			Name:   "tracepoints",
			Status: StatusWarn,
			Detail: "tracefs events directory unreadable or unmounted (may require elevated permissions); kprobe fallbacks will be used if tracepoint attach fails",
			Hint:   "ensure tracefs is mounted at /sys/kernel/tracing and run with CAP_BPF + CAP_PERFMON",
		}
	}

	var missing []string
	var permDenied bool
	for _, tp := range requiredTP {
		_, err := os.Stat(filepath.Join(traceRoot, tp, "id"))
		if err != nil {
			if os.IsPermission(err) {
				permDenied = true
			} else {
				missing = append(missing, tp)
			}
		}
	}
	if permDenied {
		return CheckResult{
			Name:   "tracepoints",
			Status: StatusWarn,
			Detail: fmt.Sprintf("cannot inspect %s without elevated permissions", traceRoot),
			Hint:   "run self-check with sudo or CAP_DAC_READ_SEARCH to verify individual tracepoint IDs",
		}
	}
	if len(missing) == 0 {
		return CheckResult{
			Name:   "tracepoints",
			Status: StatusPass,
			Detail: fmt.Sprintf("all %d target tracepoints present under %s", len(requiredTP), traceRoot),
		}
	}

	// tracepoint 缺失时检查 /proc/kallsyms 中的 kprobe 降级符号是否可用。
	hasFallback := hasKallsymsSymbols(opts.KallsymsPath, []string{"tcp_set_state", "tcp_retransmit_skb"})
	if hasFallback {
		return CheckResult{
			Name:   "tracepoints",
			Status: StatusWarn,
			Detail: fmt.Sprintf("missing tracepoints [%s]; kprobe fallback symbols found", strings.Join(missing, ", ")),
		}
	}
	return CheckResult{
		Name:   "tracepoints",
		Status: StatusFail,
		Detail: fmt.Sprintf("missing tracepoints [%s] and fallback kprobe symbols unavailable", strings.Join(missing, ", ")),
		Hint:   "verify CONFIG_TRACEPOINTS and CONFIG_KPROBES are enabled",
	}
}

func hasKallsymsSymbols(path string, want []string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	needed := make(map[string]bool, len(want))
	for _, w := range want {
		needed[w] = true
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 3 && needed[fields[2]] {
			delete(needed, fields[2])
			if len(needed) == 0 {
				return true
			}
		}
	}
	return false
}

func checkBPFSysctl(jitPath, unprivPath string) CheckResult {
	var notes []string
	if data, err := os.ReadFile(jitPath); err == nil {
		val := strings.TrimSpace(string(data))
		if val == "0" {
			notes = append(notes, "bpf_jit_enable=0 (JIT disabled)")
		} else {
			notes = append(notes, "bpf_jit_enable="+val)
		}
	}
	if data, err := os.ReadFile(unprivPath); err == nil {
		notes = append(notes, "unprivileged_bpf_disabled="+strings.TrimSpace(string(data)))
	}
	if len(notes) == 0 {
		return CheckResult{
			Name:   "bpf_sysctl",
			Status: StatusWarn,
			Detail: "could not read BPF sysctl knobs",
		}
	}
	return CheckResult{
		Name:   "bpf_sysctl",
		Status: StatusPass,
		Detail: strings.Join(notes, ", "),
	}
}
