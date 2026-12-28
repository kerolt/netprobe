package events

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// 与 bpf/include/netprobe_events.h 保持一致的事件 ABI 常量。
const (
	EventTCPState      uint8 = 1
	EventTCPAccept     uint8 = 2
	EventTCPRetransmit uint8 = 3
	EventTCPRTT        uint8 = 4
	EventTCPClose      uint8 = 5
	EventDNS           uint8 = 6

	DirUnknown  uint8 = 0
	DirOutbound uint8 = 1
	DirInbound  uint8 = 2

	FlagKprobeFallback uint8 = 1 << 0
	FlagHasQName       uint8 = 1 << 1
	FlagSampled        uint8 = 1 << 2

	AFInet  uint8 = 2
	AFInet6 uint8 = 10

	ProtoTCP uint8 = 6
	ProtoUDP uint8 = 17

	DropPathTCPState      uint32 = 0
	DropPathTCPAccept     uint32 = 1
	DropPathTCPRetransmit uint32 = 2
	DropPathTCPRTT        uint32 = 3
	DropPathTCPClose      uint32 = 4
	DropPathDNS           uint32 = 5
	DropPathMapFull       uint32 = 6
	DropPathMax           uint32 = 7

	TCPEstablished uint8 = 1
	TCPSynSent     uint8 = 2
	TCPSynRecv     uint8 = 3
	TCPFinWait1    uint8 = 4
	TCPFinWait2    uint8 = 5
	TCPTimeWait    uint8 = 6
	TCPClose       uint8 = 7
	TCPCloseWait   uint8 = 8
	TCPLastAck     uint8 = 9
	TCPListen      uint8 = 10
	TCPClosing     uint8 = 11
	TCPNewSynRecv  uint8 = 12
)

// TCPEvent 是 struct np_tcp_event 在用户态解码后的结构。
type TCPEvent struct {
	Type         uint8      `json:"-"`
	TypeName     string     `json:"type"`
	Timestamp    time.Time  `json:"ts"`
	KtimeNs      uint64     `json:"-"`
	StartNs      uint64     `json:"-"`
	SockPtr      uint64     `json:"sock_ptr"`
	PID          uint32     `json:"pid"`
	TID          uint32     `json:"tid"`
	Comm         string     `json:"comm"`
	CgroupID     uint64     `json:"cgroup_id"`
	CgroupPath   string     `json:"cgroup_path"`
	ContainerID  string     `json:"container_id,omitempty"`
	Family       string     `json:"family"`
	Protocol     string     `json:"protocol"`
	Direction    string     `json:"direction"`
	SrcAddr      netip.Addr `json:"src_addr"`
	SrcPort      uint16     `json:"src_port"`
	DstAddr      netip.Addr `json:"dst_addr"`
	DstPort      uint16     `json:"dst_port"`
	OldState     uint8      `json:"-"`
	NewState     uint8      `json:"-"`
	OldStateName string     `json:"old_state,omitempty"`
	NewStateName string     `json:"new_state"`
	SRTTUs       uint32     `json:"srtt_us"`
	RetransCount uint32     `json:"retrans_count"`
	BytesTX      uint64     `json:"bytes_tx"`
	BytesRX      uint64     `json:"bytes_rx"`
	Errno        int32      `json:"errno"`
	Flags        uint8      `json:"-"`
}

// DNSEvent 是 struct np_dns_event 在用户态解码后的结构。
type DNSEvent struct {
	TypeName     string     `json:"type"`
	Timestamp    time.Time  `json:"ts"`
	KtimeNs      uint64     `json:"-"`
	PID          uint32     `json:"pid"`
	TID          uint32     `json:"tid"`
	Comm         string     `json:"comm"`
	CgroupID     uint64     `json:"cgroup_id"`
	CgroupPath   string     `json:"cgroup_path"`
	ContainerID  string     `json:"container_id,omitempty"`
	Family       string     `json:"family"`
	Protocol     string     `json:"protocol"`
	SrcPort      uint16     `json:"src_port"`
	ResolverAddr netip.Addr `json:"resolver_addr"`
	ResolverPort uint16     `json:"resolver_port"`
	TxID         uint16     `json:"txid"`
	RCodeNum     uint8      `json:"rcode_num"`
	RCode        string     `json:"rcode"`
	DurationNs   uint64     `json:"duration_ns"`
	DurationMs   float64    `json:"duration_ms"`
	QType        string     `json:"qtype,omitempty"`
	QName        string     `json:"qname,omitempty"`
	Flags        uint8      `json:"-"`
}

// Event 封装 TCP 或 DNS 事件，供采集与流式分发管线使用。
type Event struct {
	Kind uint8
	TCP  *TCPEvent
	DNS  *DNSEvent
}

// DropSnapshot 记录内核态和用户态的累计事件丢弃计数。
type DropSnapshot struct {
	BPFRingbuf     map[string]uint64 `json:"bpf_ringbuf"`
	BPFMapFull     uint64            `json:"bpf_map_full"`
	UserspaceQueue uint64            `json:"userspace_queue"`
	DecodeErrors   uint64            `json:"decode_errors"`
	TotalDropped   uint64            `json:"total_dropped"`
}

func EventTypeName(t uint8) string {
	switch t {
	case EventTCPState:
		return "tcp_state"
	case EventTCPAccept:
		return "tcp_accept"
	case EventTCPRetransmit:
		return "tcp_retransmit"
	case EventTCPRTT:
		return "tcp_rtt"
	case EventTCPClose:
		return "tcp_close"
	case EventDNS:
		return "dns"
	default:
		return fmt.Sprintf("unknown_%d", t)
	}
}

func DropPathName(p uint32) string {
	switch p {
	case DropPathTCPState:
		return "tcp_state"
	case DropPathTCPAccept:
		return "tcp_accept"
	case DropPathTCPRetransmit:
		return "tcp_retransmit"
	case DropPathTCPRTT:
		return "tcp_rtt"
	case DropPathTCPClose:
		return "tcp_close"
	case DropPathDNS:
		return "dns"
	case DropPathMapFull:
		return "map_full"
	default:
		return fmt.Sprintf("path_%d", p)
	}
}

func DirectionName(d uint8) string {
	switch d {
	case DirOutbound:
		return "outbound"
	case DirInbound:
		return "inbound"
	default:
		return "unknown"
	}
}

func FamilyName(f uint8) string {
	switch f {
	case AFInet:
		return "ipv4"
	case AFInet6:
		return "ipv6"
	default:
		return "unknown"
	}
}

func ProtocolName(p uint8) string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	default:
		return fmt.Sprintf("proto_%d", p)
	}
}

func TCPStateName(s uint8) string {
	switch s {
	case TCPEstablished:
		return "ESTABLISHED"
	case TCPSynSent:
		return "SYN_SENT"
	case TCPSynRecv:
		return "SYN_RECV"
	case TCPFinWait1:
		return "FIN_WAIT1"
	case TCPFinWait2:
		return "FIN_WAIT2"
	case TCPTimeWait:
		return "TIME_WAIT"
	case TCPClose:
		return "CLOSE"
	case TCPCloseWait:
		return "CLOSE_WAIT"
	case TCPLastAck:
		return "LAST_ACK"
	case TCPListen:
		return "LISTEN"
	case TCPClosing:
		return "CLOSING"
	case TCPNewSynRecv:
		return "NEW_SYN_RECV"
	default:
		return fmt.Sprintf("STATE_%d", s)
	}
}

func RCodeName(code uint8) string {
	switch code {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	case 6:
		return "YXDOMAIN"
	case 7:
		return "YXRRSET"
	case 8:
		return "NXRRSET"
	case 9:
		return "NOTAUTH"
	case 10:
		return "NOTZONE"
	default:
		return fmt.Sprintf("RCODE_%d", code)
	}
}

func QTypeName(qtype uint16) string {
	switch qtype {
	case 0:
		return ""
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	case 255:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

func ErrnoName(errno int32) string {
	if errno <= 0 {
		return ""
	}
	return syscall.Errno(errno).Error()
}

// ParseIP 按 AF_INET 或 AF_INET6 解析 16 字节地址数组。
func ParseIP(family uint8, raw [16]byte) netip.Addr {
	switch family {
	case AFInet:
		return netip.AddrFrom4([4]byte{raw[0], raw[1], raw[2], raw[3]})
	case AFInet6:
		return netip.AddrFrom16(raw).Unmap()
	default:
		return netip.Addr{}
	}
}

// ParseComm 提取以 NUL 结尾的进程名字符串。
func ParseComm(raw [16]byte) string {
	n := bytes.IndexByte(raw[:], 0)
	if n < 0 {
		n = len(raw)
	}
	return string(raw[:n])
}

// DecodeDNSQName 将 DNS 原始线格式问题区字节解码为点分域名和可选 QTYPE。
func DecodeDNSQName(raw []byte) (string, uint16) {
	if len(raw) == 0 {
		return "", 0
	}
	var labels []string
	idx := 0
	for idx < len(raw) {
		l := int(raw[idx])
		idx++
		if l == 0 {
			var qtype uint16
			if idx+2 <= len(raw) {
				qtype = binary.BigEndian.Uint16(raw[idx : idx+2])
			}
			return strings.Join(labels, "."), qtype
		}
		// 拒绝压缩指针（高 2 位非零）或非法标签长度。
		if (l&0xC0) != 0 || l > 63 || idx+l > len(raw) {
			return strings.Join(labels, "."), 0
		}
		label := make([]byte, l)
		for i := 0; i < l; i++ {
			b := raw[idx+i]
			if b >= 0x20 && b <= 0x7e {
				label[i] = b
			} else {
				label[i] = '?'
			}
		}
		labels = append(labels, string(label))
		idx += l
		if len(labels) > 64 {
			break
		}
	}
	return strings.Join(labels, "."), 0
}

// EstimateBootOffsetNs 计算 wall_clock_ns - CLOCK_MONOTONIC_ns，用于将 bpf_ktime_get_ns() 换算为 UTC 时间。
func EstimateBootOffsetNs() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	monoNs := ts.Nano()
	wallNs := time.Now().UnixNano()
	return wallNs - monoNs
}

// KtimeToTime 使用 bootOffsetNs 将 bpf_ktime_get_ns() 转换为 UTC 墙钟时间。
func KtimeToTime(ktimeNs uint64, bootOffsetNs int64) time.Time {
	if ktimeNs == 0 {
		return time.Now().UTC()
	}
	return time.Unix(0, int64(ktimeNs)+bootOffsetNs).UTC()
}
