package bpf

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/kerolt/netprobe/internal/config"
	"github.com/kerolt/netprobe/internal/events"
)

func TestABIStructSizes(t *testing.T) {
	if got := unsafe.Sizeof(netprobeNpTcpEvent{}); got != 128 {
		t.Fatalf("sizeof(netprobeNpTcpEvent) = %d, want 128", got)
	}
	if got := unsafe.Sizeof(netprobeNpDnsEvent{}); got != 208 {
		t.Fatalf("sizeof(netprobeNpDnsEvent) = %d, want 208", got)
	}
	if got := unsafe.Sizeof(netprobeNpFilterCfg{}); got != 40 {
		t.Fatalf("sizeof(netprobeNpFilterCfg) = %d, want 40", got)
	}
}

func TestDecodeTCPEvent(t *testing.T) {
	wire := netprobeNpTcpEvent{
		EventType:    events.EventTCPState,
		Family:       events.AFInet,
		Protocol:     events.ProtoTCP,
		Direction:    events.DirOutbound,
		OldState:     events.TCPSynSent,
		NewState:     events.TCPEstablished,
		TimestampNs:  2_000_000_000,
		CgroupId:     999,
		SockPtr:      0xffff888100001234,
		StartNs:      1_990_000_000,
		BytesTx:      1024,
		BytesRx:      4096,
		Pid:          4321,
		Tid:          4322,
		SrttUs:       12500,
		RetransCount: 2,
		Err:          0,
		Sport:        54321,
		Dport:        443,
	}
	copy(wire.Saddr[:4], []byte{10, 0, 0, 2})
	copy(wire.Daddr[:4], []byte{93, 184, 216, 34})
	copy(wire.Comm[:], "curl")

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, &wire); err != nil {
		t.Fatal(err)
	}

	ev, err := DecodeRawEvent(buf.Bytes(), 0, nil)
	if err != nil {
		t.Fatalf("DecodeRawEvent error: %v", err)
	}
	if ev.Kind != events.EventTCPState || ev.TCP == nil {
		t.Fatalf("unexpected decoded event kind: %+v", ev)
	}
	if ev.TCP.PID != 4321 || ev.TCP.Comm != "curl" {
		t.Fatalf("unexpected pid/comm: %d / %q", ev.TCP.PID, ev.TCP.Comm)
	}
	if ev.TCP.SrcAddr != netip.MustParseAddr("10.0.0.2") || ev.TCP.DstAddr != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("unexpected addrs: %v -> %v", ev.TCP.SrcAddr, ev.TCP.DstAddr)
	}
	if ev.TCP.SRTTUs != 12500 || ev.TCP.BytesTX != 1024 || ev.TCP.BytesRX != 4096 {
		t.Fatalf("unexpected metrics: %+v", ev.TCP)
	}
}

func TestDecodeDNSEvent(t *testing.T) {
	wire := netprobeNpDnsEvent{
		EventType:    events.EventDNS,
		Family:       events.AFInet,
		Protocol:     events.ProtoUDP,
		Flags:        events.FlagHasQName,
		Rcode:        3, // NXDOMAIN
		TimestampNs:  5_000_000_000,
		CgroupId:     123,
		DurationNs:   25_500_000,
		Pid:          888,
		Tid:          888,
		Txid:         0x1234,
		Sport:        50123,
		ResolverPort: 53,
	}
	copy(wire.ResolverAddr[:4], []byte{127, 0, 0, 53})
	copy(wire.Comm[:], "dig")
	qwire := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1}
	copy(wire.QnameRaw[:], qwire)
	wire.QnameLen = uint8(len(qwire))

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, &wire); err != nil {
		t.Fatal(err)
	}

	ev, err := DecodeRawEvent(buf.Bytes(), 0, nil)
	if err != nil {
		t.Fatalf("DecodeRawEvent DNS error: %v", err)
	}
	if ev.DNS == nil || ev.DNS.RCode != "NXDOMAIN" || ev.DNS.QName != "example.com" || ev.DNS.QType != "A" {
		t.Fatalf("unexpected DNS event: %+v", ev.DNS)
	}
	if ev.DNS.DurationMs != 25.5 {
		t.Fatalf("DurationMs = %v, want 25.5", ev.DNS.DurationMs)
	}
}

func TestBuildFilterConfig(t *testing.T) {
	cfg := config.Default()
	cfg.DNS.CaptureQName = true
	cfg.Filters.PIDs = []uint32{777}
	cfg.Filters.Ports = []uint16{443}
	cfg.Filters.CIDRs = []string{"10.20.0.0/16"}
	cfg.Filters.SampleRate = 0.25
	cfg.EBPF.RTTMinInterval = config.Duration{Duration: 50 * time.Millisecond}

	fcfg := BuildFilterConfig(cfg, nil)
	if fcfg.TargetPid != 777 || (fcfg.Flags&cfgFlagFilterPID) == 0 {
		t.Fatalf("PID filter not pushed down: %+v", fcfg)
	}
	if fcfg.TargetPort != 443 || (fcfg.Flags&cfgFlagFilterPort) == 0 {
		t.Fatalf("Port filter not pushed down: %+v", fcfg)
	}
	if (fcfg.Flags & cfgFlagFilterIPv4) == 0 {
		t.Fatalf("IPv4 prefix filter not pushed down: %+v", fcfg)
	}
	if fcfg.SampleRatePpm != 250000 {
		t.Fatalf("SampleRatePpm = %d, want 250000", fcfg.SampleRatePpm)
	}
	if (fcfg.Flags & cfgFlagCaptureQName) == 0 {
		t.Fatalf("CaptureQName flag missing")
	}
}

func TestEmbeddedSpecParses(t *testing.T) {
	spec, err := loadNetprobe()
	if err != nil {
		t.Fatalf("loadNetprobe() failed: %v", err)
	}
	for _, wantMap := range []string{"events", "conn_meta", "dns_inflight", "dns_scratch", "filter_cfg", "drop_stats"} {
		if _, ok := spec.Maps[wantMap]; !ok {
			t.Errorf("missing expected BPF map %q", wantMap)
		}
	}
	for _, wantProg := range []string{
		"handle_inet_sock_set_state",
		"handle_tcp_set_state",
		"handle_inet_csk_accept",
		"handle_tcp_retransmit_skb",
		"handle_kprobe_tcp_retransmit_skb",
		"handle_tcp_rcv_established",
		"handle_tcp_probe",
		"handle_tcp_destroy_sock",
		"handle_udp_sendmsg",
		"handle_udpv6_sendmsg",
		"handle_skb_consume_udp",
	} {
		if _, ok := spec.Programs[wantProg]; !ok {
			t.Errorf("missing expected BPF program %q", wantProg)
		}
	}
}
