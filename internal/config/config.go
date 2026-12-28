package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultListenAddr = "127.0.0.1:9108"
	DefaultDBPath     = "/var/lib/netprobe/netprobe.db"
	pageSize          = 4096
)

// Duration 封装 time.Duration，支持 YAML 字符串序列化与反序列化。
type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

func (d Duration) MarshalYAML() (any, error) {
	return d.Duration.String(), nil
}

type Config struct {
	ListenAddr string        `yaml:"listen_addr"`
	LogLevel   string        `yaml:"log_level"`
	EBPF       EBPFConfig    `yaml:"ebpf"`
	DNS        DNSConfig     `yaml:"dns"`
	Filters    FilterConfig  `yaml:"filters"`
	Storage    StorageConfig `yaml:"storage"`
	Metrics    MetricsConfig `yaml:"metrics"`
	JSONL      JSONLConfig   `yaml:"jsonl"`
}

type EBPFConfig struct {
	RingbufBytes     int      `yaml:"ringbuf_bytes"`
	MaxConnEntries   int      `yaml:"max_conn_entries"`
	MaxDNSInflight   int      `yaml:"max_dns_inflight"`
	RTTProbeMode     string   `yaml:"rtt_probe_mode"`
	RTTMinInterval   Duration `yaml:"rtt_min_interval"`
	ConnectionsOnly  bool     `yaml:"connections_only"`
	DropPollInterval Duration `yaml:"drop_poll_interval"`
}

type DNSConfig struct {
	Enabled      bool   `yaml:"enabled"`
	Port         uint16 `yaml:"port"`
	CaptureQName bool   `yaml:"capture_qname"`
}

type FilterConfig struct {
	PIDs        []uint32 `yaml:"pids"`
	CgroupPaths []string `yaml:"cgroup_paths"`
	Ports       []uint16 `yaml:"ports"`
	CIDRs       []string `yaml:"cidrs"`
	SampleRate  float64  `yaml:"sample_rate"`
}

type StorageConfig struct {
	Path            string   `yaml:"path"`
	Retention       Duration `yaml:"retention"`
	CleanupInterval Duration `yaml:"cleanup_interval"`
	BatchSize       int      `yaml:"batch_size"`
	FlushInterval   Duration `yaml:"flush_interval"`
	MaxConnections  int      `yaml:"max_connections"`
	MaxDNSQueries   int      `yaml:"max_dns_queries"`
}

type MetricsConfig struct {
	MaxLabelGroups int `yaml:"max_label_groups"`
}

type JSONLConfig struct {
	Output     string `yaml:"output"`
	BufferSize int    `yaml:"buffer_size"`
}

// Default 返回符合 SPEC.md 默认值的配置。
func Default() Config {
	return Config{
		ListenAddr: DefaultListenAddr,
		LogLevel:   "info",
		EBPF: EBPFConfig{
			RingbufBytes:     4 * 1024 * 1024,
			MaxConnEntries:   65536,
			MaxDNSInflight:   16384,
			RTTProbeMode:     "kprobe",
			RTTMinInterval:   Duration{100 * time.Millisecond},
			ConnectionsOnly:  false,
			DropPollInterval: Duration{2 * time.Second},
		},
		DNS: DNSConfig{
			Enabled:      true,
			Port:         53,
			CaptureQName: false,
		},
		Filters: FilterConfig{
			SampleRate: 1.0,
		},
		Storage: StorageConfig{
			Path:            DefaultDBPath,
			Retention:       Duration{24 * time.Hour},
			CleanupInterval: Duration{5 * time.Minute},
			BatchSize:       256,
			FlushInterval:   Duration{500 * time.Millisecond},
			MaxConnections:  500000,
			MaxDNSQueries:   500000,
		},
		Metrics: MetricsConfig{
			MaxLabelGroups: 500,
		},
		JSONL: JSONLConfig{
			Output:     "",
			BufferSize: 4096,
		},
	}
}

// Load 从 YAML 文件加载配置（覆盖在默认值之上）并执行校验。
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, cfg.Validate()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %q: %w", path, err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Validate 校验全部配置项约束。
func (c *Config) Validate() error {
	var errs []error

	if strings.TrimSpace(c.ListenAddr) == "" {
		errs = append(errs, errors.New("listen_addr must not be empty"))
	}
	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("invalid log_level %q (want debug|info|warn|error)", c.LogLevel))
	}

	if c.EBPF.RingbufBytes < pageSize || (c.EBPF.RingbufBytes%pageSize) != 0 || (c.EBPF.RingbufBytes&(c.EBPF.RingbufBytes-1)) != 0 {
		errs = append(errs, fmt.Errorf("ebpf.ringbuf_bytes (%d) must be a power-of-two multiple of %d", c.EBPF.RingbufBytes, pageSize))
	}
	if c.EBPF.MaxConnEntries < 64 {
		errs = append(errs, fmt.Errorf("ebpf.max_conn_entries (%d) must be >= 64", c.EBPF.MaxConnEntries))
	}
	if c.EBPF.MaxDNSInflight < 64 {
		errs = append(errs, fmt.Errorf("ebpf.max_dns_inflight (%d) must be >= 64", c.EBPF.MaxDNSInflight))
	}
	if c.EBPF.RTTProbeMode != "kprobe" && c.EBPF.RTTProbeMode != "tracepoint" {
		errs = append(errs, fmt.Errorf("ebpf.rtt_probe_mode %q must be kprobe or tracepoint", c.EBPF.RTTProbeMode))
	}
	if c.EBPF.RTTMinInterval.Duration < 0 {
		errs = append(errs, errors.New("ebpf.rtt_min_interval must be >= 0"))
	}
	if c.EBPF.DropPollInterval.Duration <= 0 {
		errs = append(errs, errors.New("ebpf.drop_poll_interval must be > 0"))
	}

	if c.DNS.Port == 0 {
		errs = append(errs, errors.New("dns.port must be in 1..65535"))
	}

	if c.Filters.SampleRate <= 0 || c.Filters.SampleRate > 1.0 {
		errs = append(errs, fmt.Errorf("filters.sample_rate (%v) must be in (0, 1.0]", c.Filters.SampleRate))
	}
	for _, p := range c.Filters.Ports {
		if p == 0 {
			errs = append(errs, errors.New("filters.ports entries must be in 1..65535"))
		}
	}
	for _, cidr := range c.Filters.CIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			errs = append(errs, fmt.Errorf("invalid filters.cidrs entry %q: %w", cidr, err))
		}
	}

	if c.Storage.Retention.Duration <= 0 {
		errs = append(errs, errors.New("storage.retention must be > 0"))
	}
	if c.Storage.CleanupInterval.Duration <= 0 {
		errs = append(errs, errors.New("storage.cleanup_interval must be > 0"))
	}
	if c.Storage.BatchSize <= 0 {
		errs = append(errs, errors.New("storage.batch_size must be > 0"))
	}
	if c.Storage.FlushInterval.Duration <= 0 {
		errs = append(errs, errors.New("storage.flush_interval must be > 0"))
	}
	if c.Storage.MaxConnections <= 0 {
		errs = append(errs, errors.New("storage.max_connections must be > 0"))
	}
	if c.Storage.MaxDNSQueries <= 0 {
		errs = append(errs, errors.New("storage.max_dns_queries must be > 0"))
	}

	if c.Metrics.MaxLabelGroups <= 0 {
		errs = append(errs, errors.New("metrics.max_label_groups must be > 0"))
	}
	if c.JSONL.BufferSize <= 0 {
		errs = append(errs, errors.New("jsonl.buffer_size must be > 0"))
	}

	return errors.Join(errs...)
}

// CompiledFilters 保存预解析后的过滤规则，便于用户态快速匹配。
type CompiledFilters struct {
	PIDs        map[uint32]struct{}
	CgroupPaths []string
	Ports       map[uint16]struct{}
	Prefixes    []netip.Prefix
}

// Compile 将 FilterConfig 解析为可直接匹配的规则集合。
func (f FilterConfig) Compile() (CompiledFilters, error) {
	cf := CompiledFilters{
		CgroupPaths: make([]string, 0, len(f.CgroupPaths)),
		Prefixes:    make([]netip.Prefix, 0, len(f.CIDRs)),
	}
	if len(f.PIDs) > 0 {
		cf.PIDs = make(map[uint32]struct{}, len(f.PIDs))
		for _, pid := range f.PIDs {
			cf.PIDs[pid] = struct{}{}
		}
	}
	for _, p := range f.CgroupPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			cf.CgroupPaths = append(cf.CgroupPaths, trimmed)
		}
	}
	if len(f.Ports) > 0 {
		cf.Ports = make(map[uint16]struct{}, len(f.Ports))
		for _, port := range f.Ports {
			cf.Ports[port] = struct{}{}
		}
	}
	for _, cidr := range f.CIDRs {
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			return cf, err
		}
		cf.Prefixes = append(cf.Prefixes, pfx)
	}
	return cf, nil
}

// Match 判断事件属性是否满足所有已配置的过滤条件。
func (cf CompiledFilters) Match(pid uint32, cgroupPath string, sport, dport uint16, saddr, daddr netip.Addr) bool {
	if len(cf.PIDs) > 0 {
		if _, ok := cf.PIDs[pid]; !ok {
			return false
		}
	}
	if len(cf.CgroupPaths) > 0 {
		matched := false
		for _, prefix := range cf.CgroupPaths {
			if strings.HasPrefix(cgroupPath, prefix) || strings.Contains(cgroupPath, prefix) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(cf.Ports) > 0 {
		_, okS := cf.Ports[sport]
		_, okD := cf.Ports[dport]
		if !okS && !okD {
			return false
		}
	}
	if len(cf.Prefixes) > 0 {
		matched := false
		for _, pfx := range cf.Prefixes {
			if (saddr.IsValid() && pfx.Contains(saddr)) || (daddr.IsValid() && pfx.Contains(daddr)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}
