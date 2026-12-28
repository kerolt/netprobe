package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -Wno-missing-declarations -I../../bpf/include" -target amd64 -type np_tcp_event -type np_dns_event -type np_filter_cfg netprobe ../../bpf/netprobe.bpf.c
