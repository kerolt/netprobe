package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"unsafe"

	"github.com/kerolt/netprobe/internal/cgroup"
	"github.com/kerolt/netprobe/internal/config"
	"github.com/kerolt/netprobe/internal/events"
)

const (
	tcpEventSize  = int(unsafe.Sizeof(netprobeNpTcpEvent{}))
	dnsEventSize  = int(unsafe.Sizeof(netprobeNpDnsEvent{}))
	filterCfgSize = int(unsafe.Sizeof(netprobeNpFilterCfg{}))

	cfgFlagDNSEnabled      uint32 = 1 << 0
	cfgFlagRTTEnabled      uint32 = 1 << 1
	cfgFlagCaptureQName    uint32 = 1 << 2
	cfgFlagConnectionsOnly uint32 = 1 << 3
	cfgFlagFilterPID       uint32 = 1 << 4
	cfgFlagFilterCgroup    uint32 = 1 << 5
	cfgFlagFilterPort      uint32 = 1 << 6
	cfgFlagFilterIPv4      uint32 = 1 << 7
)

// DecodeRawEvent 使用 bpf2go 生成的 ABI 结构体将原始 ringbuf 字节解码为 events.Event。
func DecodeRawEvent(raw []byte, bootOffsetNs int64, cgResolver *cgroup.Resolver) (events.Event, error) {
	if len(raw) == 0 {
		return events.Event{}, fmt.Errorf("empty ringbuf record")
	}

	evType := raw[0]
	switch evType {
	case events.EventTCPState,
		events.EventTCPAccept,
		events.EventTCPRetransmit,
		events.EventTCPRTT,
		events.EventTCPClose:
		if len(raw) < tcpEventSize {
			return events.Event{}, fmt.Errorf("short tcp event: got %d bytes, need %d", len(raw), tcpEventSize)
		}
		var wire netprobeNpTcpEvent
		if err := binary.Read(bytes.NewReader(raw[:tcpEventSize]), binary.NativeEndian, &wire); err != nil {
			return events.Event{}, fmt.Errorf("decode tcp event: %w", err)
		}
		return events.Event{
			Kind: evType,
			TCP:  convertTCPEvent(&wire, bootOffsetNs, cgResolver),
		}, nil

	case events.EventDNS:
		if len(raw) < dnsEventSize {
			return events.Event{}, fmt.Errorf("short dns event: got %d bytes, need %d", len(raw), dnsEventSize)
		}
		var wire netprobeNpDnsEvent
		if err := binary.Read(bytes.NewReader(raw[:dnsEventSize]), binary.NativeEndian, &wire); err != nil {
			return events.Event{}, fmt.Errorf("decode dns event: %w", err)
		}
		return events.Event{
			Kind: evType,
			DNS:  convertDNSEvent(&wire, bootOffsetNs, cgResolver),
		}, nil

	default:
		return events.Event{}, fmt.Errorf("unknown event type %d (len=%d)", evType, len(raw))
	}
}

func convertTCPEvent(w *netprobeNpTcpEvent, bootOffsetNs int64, cgResolver *cgroup.Resolver) *events.TCPEvent {
	cgPath, ctrID := resolveCgroup(w.CgroupId, cgResolver)
	ev := &events.TCPEvent{
		Type:         w.EventType,
		TypeName:     events.EventTypeName(w.EventType),
		Timestamp:    events.KtimeToTime(w.TimestampNs, bootOffsetNs),
		KtimeNs:      w.TimestampNs,
		StartNs:      w.StartNs,
		SockPtr:      w.SockPtr,
		PID:          w.Pid,
		TID:          w.Tid,
		Comm:         events.ParseComm(w.Comm),
		CgroupID:     w.CgroupId,
		CgroupPath:   cgPath,
		ContainerID:  ctrID,
		Family:       events.FamilyName(w.Family),
		Protocol:     events.ProtocolName(w.Protocol),
		Direction:    events.DirectionName(w.Direction),
		SrcAddr:      events.ParseIP(w.Family, w.Saddr),
		SrcPort:      w.Sport,
		DstAddr:      events.ParseIP(w.Family, w.Daddr),
		DstPort:      w.Dport,
		OldState:     w.OldState,
		NewState:     w.NewState,
		NewStateName: events.TCPStateName(w.NewState),
		SRTTUs:       w.SrttUs,
		RetransCount: w.RetransCount,
		BytesTX:      w.BytesTx,
		BytesRX:      w.BytesRx,
		Errno:        w.Err,
		Flags:        w.Flags,
	}
	if w.OldState != 0 {
		ev.OldStateName = events.TCPStateName(w.OldState)
	}
	return ev
}

func convertDNSEvent(w *netprobeNpDnsEvent, bootOffsetNs int64, cgResolver *cgroup.Resolver) *events.DNSEvent {
	cgPath, ctrID := resolveCgroup(w.CgroupId, cgResolver)
	var qname string
	var qtype uint16 = w.Qtype
	if w.QnameLen > 0 {
		n := int(w.QnameLen)
		if n > len(w.QnameRaw) {
			n = len(w.QnameRaw)
		}
		var parsedQType uint16
		qname, parsedQType = events.DecodeDNSQName(w.QnameRaw[:n])
		if qtype == 0 {
			qtype = parsedQType
		}
	}

	return &events.DNSEvent{
		TypeName:     events.EventTypeName(events.EventDNS),
		Timestamp:    events.KtimeToTime(w.TimestampNs, bootOffsetNs),
		KtimeNs:      w.TimestampNs,
		PID:          w.Pid,
		TID:          w.Tid,
		Comm:         events.ParseComm(w.Comm),
		CgroupID:     w.CgroupId,
		CgroupPath:   cgPath,
		ContainerID:  ctrID,
		Family:       events.FamilyName(w.Family),
		Protocol:     events.ProtocolName(w.Protocol),
		SrcPort:      w.Sport,
		ResolverAddr: events.ParseIP(w.Family, w.ResolverAddr),
		ResolverPort: w.ResolverPort,
		TxID:         w.Txid,
		RCodeNum:     w.Rcode,
		RCode:        events.RCodeName(w.Rcode),
		DurationNs:   w.DurationNs,
		DurationMs:   float64(w.DurationNs) / 1e6,
		QType:        events.QTypeName(qtype),
		QName:        qname,
		Flags:        w.Flags,
	}
}

func resolveCgroup(id uint64, r *cgroup.Resolver) (path, containerID string) {
	if r == nil {
		if id == 0 {
			return "/", ""
		}
		return fmt.Sprintf("cgroup:%d", id), ""
	}
	info := r.Resolve(id)
	return info.Path, info.ContainerID
}

// BuildFilterConfig 将用户态配置转换为 BPF filter_cfg 映射表条目。
// 单值过滤条件（单 PID、精确 cgroup 路径、单端口、单 IPv4 CIDR）下推至内核；
// 多值条件及 IPv6/前缀匹配在用户态补充过滤。
func BuildFilterConfig(cfg config.Config, cgResolver *cgroup.Resolver) netprobeNpFilterCfg {
	out := netprobeNpFilterCfg{
		RttMinIntervalNs: uint64(cfg.EBPF.RTTMinInterval.Duration.Nanoseconds()),
		SampleRatePpm:    uint32(cfg.Filters.SampleRate * 1_000_000),
		DnsPort:          cfg.DNS.Port,
	}
	if out.SampleRatePpm == 0 {
		out.SampleRatePpm = 1
	}
	if out.SampleRatePpm > 1_000_000 {
		out.SampleRatePpm = 1_000_000
	}

	if cfg.EBPF.ConnectionsOnly {
		out.Flags |= cfgFlagConnectionsOnly
	} else {
		out.Flags |= cfgFlagRTTEnabled
		if cfg.DNS.Enabled {
			out.Flags |= cfgFlagDNSEnabled
			if cfg.DNS.CaptureQName {
				out.Flags |= cfgFlagCaptureQName
			}
		}
	}

	if len(cfg.Filters.PIDs) == 1 {
		out.Flags |= cfgFlagFilterPID
		out.TargetPid = cfg.Filters.PIDs[0]
	}
	if len(cfg.Filters.CgroupPaths) == 1 && cgResolver != nil {
		if id, err := cgResolver.ResolveIDByPath(cfg.Filters.CgroupPaths[0]); err == nil && id > 0 {
			out.Flags |= cfgFlagFilterCgroup
			out.TargetCgroupId = id
		}
	}
	if len(cfg.Filters.Ports) == 1 {
		out.Flags |= cfgFlagFilterPort
		out.TargetPort = cfg.Filters.Ports[0]
	}
	if len(cfg.Filters.CIDRs) == 1 {
		if pfx, err := netip.ParsePrefix(cfg.Filters.CIDRs[0]); err == nil && pfx.Addr().Is4() {
			ip4 := pfx.Masked().Addr().As4()
			bits := pfx.Bits()
			var maskHost uint32
			if bits > 0 {
				maskHost = ^uint32(0) << (32 - bits)
			}
			var maskBytes [4]byte
			binary.BigEndian.PutUint32(maskBytes[:], maskHost)
			out.Flags |= cfgFlagFilterIPv4
			out.Ipv4Prefix = binary.NativeEndian.Uint32(ip4[:])
			out.Ipv4Mask = binary.NativeEndian.Uint32(maskBytes[:])
		}
	}

	return out
}
