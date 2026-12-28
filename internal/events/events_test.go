package events

import (
	"net/netip"
	"testing"
)

func TestDecodeDNSQName(t *testing.T) {
	// "api.example.com" + QTYPE=AAAA (28) + QCLASS=IN (1) 的 DNS 线格式字节
	wire := []byte{
		3, 'a', 'p', 'i',
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0, 28,
		0, 1,
	}
	name, qtype := DecodeDNSQName(wire)
	if name != "api.example.com" {
		t.Fatalf("DecodeDNSQName name = %q, want api.example.com", name)
	}
	if qtype != 28 || QTypeName(qtype) != "AAAA" {
		t.Fatalf("DecodeDNSQName qtype = %d (%s), want 28 (AAAA)", qtype, QTypeName(qtype))
	}

	// 截断缓冲区不应触发 panic，并应返回已完整解码的前缀标签。
	trunc := []byte{3, 'w', 'w', 'w', 10, 'e', 'x'}
	name2, qtype2 := DecodeDNSQName(trunc)
	if name2 != "www" || qtype2 != 0 {
		t.Fatalf("truncated decode = (%q, %d), want (www, 0)", name2, qtype2)
	}

	// 遇到压缩指针应安全终止解码。
	ptr := []byte{3, 'f', 'o', 'o', 0xC0, 0x0C}
	name3, _ := DecodeDNSQName(ptr)
	if name3 != "foo" {
		t.Fatalf("pointer decode = %q, want foo", name3)
	}
}

func TestParseIPAndComm(t *testing.T) {
	var raw4 [16]byte
	copy(raw4[:4], []byte{10, 0, 2, 15})
	if got := ParseIP(AFInet, raw4); got != netip.MustParseAddr("10.0.2.15") {
		t.Fatalf("ParseIP v4 = %v", got)
	}

	var raw6 [16]byte
	raw6[15] = 1
	if got := ParseIP(AFInet6, raw6); got != netip.MustParseAddr("::1") {
		t.Fatalf("ParseIP v6 = %v", got)
	}

	var comm [16]byte
	copy(comm[:], "curl\x00garbage")
	if got := ParseComm(comm); got != "curl" {
		t.Fatalf("ParseComm = %q, want curl", got)
	}
}

func TestNames(t *testing.T) {
	if RCodeName(0) != "NOERROR" || RCodeName(3) != "NXDOMAIN" || RCodeName(2) != "SERVFAIL" {
		t.Fatal("unexpected RCodeName mappings")
	}
	if TCPStateName(TCPEstablished) != "ESTABLISHED" || TCPStateName(TCPSynSent) != "SYN_SENT" {
		t.Fatal("unexpected TCPStateName mappings")
	}
	if EventTypeName(EventTCPClose) != "tcp_close" || EventTypeName(EventDNS) != "dns" {
		t.Fatal("unexpected EventTypeName mappings")
	}
}
