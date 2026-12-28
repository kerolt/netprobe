/* SPDX-License-Identifier: Apache-2.0 */
#ifndef __NETPROBE_EVENTS_H__
#define __NETPROBE_EVENTS_H__

/*
 * eBPF C 与 Go（通过 bpf2go）共享的事件 ABI 单一定义源。
 * 除非明确注明，所有多字节字段均采用主机字节序。
 * IPv4 地址占用 saddr/daddr/resolver_addr 的前 4 字节（网络字节序）。
 */

#define NP_COMM_LEN      16
#define NP_DNS_QNAME_MAX 128

enum np_event_type {
	NP_EVENT_TCP_STATE      = 1,
	NP_EVENT_TCP_ACCEPT     = 2,
	NP_EVENT_TCP_RETRANSMIT = 3,
	NP_EVENT_TCP_RTT        = 4,
	NP_EVENT_TCP_CLOSE      = 5,
	NP_EVENT_DNS            = 6,
};

enum np_direction {
	NP_DIR_UNKNOWN  = 0,
	NP_DIR_OUTBOUND = 1,
	NP_DIR_INBOUND  = 2,
};

enum np_event_flags {
	NP_FLAG_KPROBE_FALLBACK = 1 << 0,
	NP_FLAG_HAS_QNAME       = 1 << 1,
	NP_FLAG_SAMPLED         = 1 << 2,
};

enum np_drop_path {
	NP_DROP_TCP_STATE      = 0,
	NP_DROP_TCP_ACCEPT     = 1,
	NP_DROP_TCP_RETRANSMIT = 2,
	NP_DROP_TCP_RTT        = 3,
	NP_DROP_TCP_CLOSE      = 4,
	NP_DROP_DNS            = 5,
	NP_DROP_MAP_FULL       = 6,
	NP_DROP_MAX            = 7,
};

enum np_cfg_flags {
	NP_CFG_DNS_ENABLED      = 1 << 0,
	NP_CFG_RTT_ENABLED      = 1 << 1,
	NP_CFG_CAPTURE_QNAME    = 1 << 2,
	NP_CFG_CONNECTIONS_ONLY = 1 << 3,
	NP_CFG_FILTER_PID       = 1 << 4,
	NP_CFG_FILTER_CGROUP    = 1 << 5,
	NP_CFG_FILTER_PORT      = 1 << 6,
	NP_CFG_FILTER_IPV4      = 1 << 7,
};

/* 128 字节 TCP 生命周期与连接质量事件（自然对齐，无隐式填充）。 */
struct np_tcp_event {
	__u8  event_type;        /* 偏移 0:   enum np_event_type（1..5） */
	__u8  family;            /* 偏移 1:   AF_INET(2) 或 AF_INET6(10) */
	__u8  protocol;          /* 偏移 2:   IPPROTO_TCP(6) */
	__u8  flags;             /* 偏移 3:   enum np_event_flags 位掩码 */
	__u8  direction;         /* 偏移 4:   enum np_direction */
	__u8  old_state;         /* 偏移 5:   原 TCP 状态 */
	__u8  new_state;         /* 偏移 6:   新/当前 TCP 状态 */
	__u8  _pad0;             /* 偏移 7:   显式零填充 */
	__u64 timestamp_ns;      /* 偏移 8:   bpf_ktime_get_ns() 时间戳 */
	__u64 cgroup_id;         /* 偏移 16:  cgroup v2 inode ID */
	__u64 sock_ptr;          /* 偏移 24:  内核 struct sock* 指针 */
	__u64 start_ns;          /* 偏移 32:  建连起始 ktime_ns（未知为 0） */
	__u64 bytes_tx;          /* 偏移 40:  累计发送字节数 */
	__u64 bytes_rx;          /* 偏移 48:  累计接收字节数 */
	__u32 pid;               /* 偏移 56:  用户态 PID（tgid） */
	__u32 tid;               /* 偏移 60:  内核线程 ID */
	__u32 srtt_us;           /* 偏移 64:  平滑 RTT（微秒） */
	__u32 retrans_count;     /* 偏移 68:  当前连接累计观测重传次数 */
	__s32 err;               /* 偏移 72:  正值 errno / sk_err（无错误为 0） */
	__u16 sport;             /* 偏移 76:  源端口（主机字节序） */
	__u16 dport;             /* 偏移 78:  目标端口（主机字节序） */
	__u8  saddr[16];         /* 偏移 80:  IPv4 占前 4 字节，IPv6 占 16 字节 */
	__u8  daddr[16];         /* 偏移 96:  IPv4 占前 4 字节，IPv6 占 16 字节 */
	__u8  comm[NP_COMM_LEN]; /* 偏移 112: NUL 结尾的进程名 */
};

/* 208 字节 UDP DNS 查询/响应事件（自然对齐，无隐式填充）。 */
struct np_dns_event {
	__u8  event_type;                 /* 偏移 0:   NP_EVENT_DNS(6) */
	__u8  family;                     /* 偏移 1:   AF_INET(2) 或 AF_INET6(10) */
	__u8  protocol;                   /* 偏移 2:   IPPROTO_UDP(17) */
	__u8  flags;                      /* 偏移 3:   enum np_event_flags 位掩码 */
	__u8  rcode;                      /* 偏移 4:   DNS 响应码（0..15） */
	__u8  qname_len;                  /* 偏移 5:   qname_raw 有效长度（关闭时为 0） */
	__u16 qtype;                      /* 偏移 6:   可选 DNS QTYPE（未知为 0） */
	__u64 timestamp_ns;               /* 偏移 8:   响应到达时的 ktime_ns */
	__u64 cgroup_id;                  /* 偏移 16:  cgroup v2 inode ID */
	__u64 duration_ns;                /* 偏移 24:  响应时间减去查询时间（纳秒） */
	__u32 pid;                        /* 偏移 32:  发起查询的用户态 PID（tgid） */
	__u32 tid;                        /* 偏移 36:  发起查询的线程 ID */
	__u16 txid;                       /* 偏移 40:  DNS 事务 ID（主机字节序） */
	__u16 sport;                      /* 偏移 42:  本地 UDP 源端口（主机字节序） */
	__u16 resolver_port;              /* 偏移 44:  Resolver 端口（主机字节序） */
	__u16 _pad0;                      /* 偏移 46:  显式零填充 */
	__u8  resolver_addr[16];          /* 偏移 48:  Resolver IP 地址 */
	__u8  comm[NP_COMM_LEN];          /* 偏移 64:  发起查询的进程名 */
	__u8  qname_raw[NP_DNS_QNAME_MAX]; /* 偏移 80:  原始 DNS 线格式 QNAME 字节 */
};

/* 存放在 filter_cfg[0] 中的 BPF 运行时过滤与采样配置。 */
struct np_filter_cfg {
	__u64 target_cgroup_id;
	__u64 rtt_min_interval_ns;
	__u32 flags;
	__u32 target_pid;
	__u32 sample_rate_ppm; /* 1..1000000；0 或 >= 1000000 表示全量采集 */
	__u32 ipv4_prefix;     /* 网络字节序 */
	__u32 ipv4_mask;       /* 网络字节序 */
	__u16 target_port;     /* 主机字节序；匹配 sport 或 dport */
	__u16 dns_port;        /* 主机字节序；默认 53 */
};

#ifdef __BPF__
_Static_assert(sizeof(struct np_tcp_event) == 128, "np_tcp_event size must be 128 bytes");
_Static_assert(sizeof(struct np_dns_event) == 208, "np_dns_event size must be 208 bytes");
_Static_assert(sizeof(struct np_filter_cfg) == 40, "np_filter_cfg size must be 40 bytes");
#endif

#endif /* __NETPROBE_EVENTS_H__ */
