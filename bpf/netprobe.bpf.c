// SPDX-License-Identifier: Apache-2.0
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#include "netprobe_events.h"

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

#define NP_PROTO_TCP               6
#define NP_PROTO_UDP               17
#define NP_DEFAULT_RTT_INTERVAL_NS 100000000ULL /* 100 ms */
#define NP_DEFAULT_DNS_PORT        53

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* 在 BTF 中保留 ringbuf 事件类型，供 bpf2go 自动生成 Go 结构体。 */
const struct np_tcp_event *unused_np_tcp_event __attribute__((unused));
const struct np_dns_event *unused_np_dns_event __attribute__((unused));
const struct np_filter_cfg *unused_np_filter_cfg __attribute__((unused));

struct np_conn_meta {
	__u64 cgroup_id;
	__u64 start_ns;
	__u64 last_rtt_ns;
	__u32 pid;
	__u32 tid;
	__u32 retrans_count;
	__u8  direction;
	__u8  closed_emitted;
	__u8  _pad[2];
	__u8  comm[NP_COMM_LEN];
};

struct np_dns_key {
	__u64 sock_ptr;
	__u16 txid;
	__u16 _pad[3];
};

struct np_dns_meta {
	__u64 query_ns;
	__u64 cgroup_id;
	__u32 pid;
	__u32 tid;
	__u16 sport;
	__u16 resolver_port;
	__u8  family;
	__u8  qname_len;
	__u8  flags;
	__u8  _pad;
	__u8  resolver_addr[16];
	__u8  comm[NP_COMM_LEN];
	__u8  qname_raw[NP_DNS_QNAME_MAX];
};

struct np_dns_hdr {
	__be16 txid;
	__be16 flags;
	__be16 qdcount;
	__be16 ancount;
	__be16 nscount;
	__be16 arcount;
};

struct np_tuple {
	__u8  family;
	__u8  _pad;
	__u16 sport;
	__u16 dport;
	__u16 _pad2;
	__u8  saddr[16];
	__u8  daddr[16];
};

/* ---- BPF 映射表 ---- */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct np_conn_meta);
} conn_meta SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct np_dns_key);
	__type(value, struct np_dns_meta);
} dns_inflight SEC(".maps");

/* 每 CPU 临时缓冲区，确保函数栈占用远低于 512 字节的 verifier 上限。 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct np_dns_meta);
} dns_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct np_filter_cfg);
} filter_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NP_DROP_MAX);
	__type(key, __u32);
	__type(value, __u64);
} drop_stats SEC(".maps");

/* ---- 公共辅助函数 ---- */

static __always_inline void record_drop(__u32 path)
{
	__u64 *cnt = bpf_map_lookup_elem(&drop_stats, &path);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);
}

static __always_inline struct np_filter_cfg *get_cfg(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&filter_cfg, &key);
}

static __always_inline bool pass_sample(const struct np_filter_cfg *cfg, __u8 *ev_flags)
{
	if (!cfg || cfg->sample_rate_ppm == 0 || cfg->sample_rate_ppm >= 1000000)
		return true;
	if ((bpf_get_prandom_u32() % 1000000) < cfg->sample_rate_ppm) {
		*ev_flags |= NP_FLAG_SAMPLED;
		return true;
	}
	return false;
}

static __always_inline bool pass_filters(
	const struct np_filter_cfg *cfg, __u32 pid, __u64 cgroup_id,
	__u16 sport, __u16 dport, __u8 family, const __u8 *saddr, const __u8 *daddr)
{
	if (!cfg)
		return true;
	if ((cfg->flags & NP_CFG_FILTER_PID) && pid != cfg->target_pid)
		return false;
	if ((cfg->flags & NP_CFG_FILTER_CGROUP) && cgroup_id != cfg->target_cgroup_id)
		return false;
	if ((cfg->flags & NP_CFG_FILTER_PORT) && sport != cfg->target_port && dport != cfg->target_port)
		return false;
	if ((cfg->flags & NP_CFG_FILTER_IPV4) && family == AF_INET) {
		__u32 s4 = 0, d4 = 0;
		if (saddr)
			__builtin_memcpy(&s4, saddr, 4);
		if (daddr)
			__builtin_memcpy(&d4, daddr, 4);
		if ((s4 & cfg->ipv4_mask) != cfg->ipv4_prefix &&
		    (d4 & cfg->ipv4_mask) != cfg->ipv4_prefix)
			return false;
	}
	return true;
}

static __always_inline void read_sock_tuple(const struct sock *sk, struct np_tuple *t)
{
	__u16 family = 0, sport = 0;
	__be16 dport = 0;
	BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);
	BPF_CORE_READ_INTO(&sport, sk, __sk_common.skc_num);
	BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
	t->family = (__u8)family;
	t->sport = sport;
	t->dport = bpf_ntohs(dport);
	if (family == AF_INET) {
		BPF_CORE_READ_INTO(&t->saddr, sk, __sk_common.skc_rcv_saddr);
		BPF_CORE_READ_INTO(&t->daddr, sk, __sk_common.skc_daddr);
	} else if (family == AF_INET6) {
		BPF_CORE_READ_INTO(&t->saddr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&t->daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
}

static __always_inline void fill_current_proc(struct np_conn_meta *meta, __u64 now, __u8 dir)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	meta->pid = (__u32)(pid_tgid >> 32);
	meta->tid = (__u32)pid_tgid;
	meta->cgroup_id = bpf_get_current_cgroup_id();
	meta->start_ns = now;
	meta->direction = dir;
	bpf_get_current_comm(meta->comm, sizeof(meta->comm));
}

static __always_inline int emit_tcp_event(
	const struct sock *sk, const struct np_tuple *t, const struct np_conn_meta *meta,
	__u8 event_type, __u8 old_st, __u8 new_st, __s32 override_err,
	__u32 override_srtt, __u8 ev_flags, __u32 drop_path, __u64 now)
{
	struct np_tcp_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		record_drop(drop_path);
		return -1;
	}

	__builtin_memset(ev, 0, sizeof(*ev));
	ev->event_type = event_type;
	ev->family = t->family;
	ev->protocol = NP_PROTO_TCP;
	ev->flags = ev_flags;
	ev->old_state = old_st;
	ev->new_state = new_st;
	ev->timestamp_ns = now;
	ev->sock_ptr = (__u64)sk;
	ev->sport = t->sport;
	ev->dport = t->dport;
	__builtin_memcpy(ev->saddr, t->saddr, 16);
	__builtin_memcpy(ev->daddr, t->daddr, 16);

	if (meta) {
		ev->pid = meta->pid;
		ev->tid = meta->tid;
		ev->cgroup_id = meta->cgroup_id;
		ev->start_ns = meta->start_ns;
		ev->direction = meta->direction;
		ev->retrans_count = meta->retrans_count;
		__builtin_memcpy(ev->comm, meta->comm, NP_COMM_LEN);
	} else if (event_type == NP_EVENT_TCP_RETRANSMIT) {
		ev->retrans_count = 1;
	}

	const struct tcp_sock *tp = (const struct tcp_sock *)sk;
	__u32 srtt = 0;
	__s32 sk_err = 0;
	BPF_CORE_READ_INTO(&srtt, tp, srtt_us);
	ev->srtt_us = override_srtt > 0 ? override_srtt : (srtt >> 3);
	if (bpf_core_field_exists(tp->bytes_sent))
		BPF_CORE_READ_INTO(&ev->bytes_tx, tp, bytes_sent);
	else
		BPF_CORE_READ_INTO(&ev->bytes_tx, tp, bytes_acked);
	BPF_CORE_READ_INTO(&ev->bytes_rx, tp, bytes_received);
	BPF_CORE_READ_INTO(&sk_err, sk, sk_err);
	ev->err = override_err != 0 ? (override_err < 0 ? -override_err : override_err) : sk_err;

	bpf_ringbuf_submit(ev, 0);
	return 0;
}

/* ---- TCP 状态迁移（Tracepoint 与 Kprobe 降级路径） ---- */

static __always_inline int handle_tcp_state_common(
	const struct sock *sk, __u8 oldstate, __u8 newstate,
	const struct np_tuple *t, __u8 extra_flags)
{
	if (!sk || (t->family != AF_INET && t->family != AF_INET6))
		return 0;

	__u64 sk_key = (__u64)sk;
	__u64 now = bpf_ktime_get_ns();
	struct np_filter_cfg *cfg = get_cfg();
	struct np_conn_meta *meta = bpf_map_lookup_elem(&conn_meta, &sk_key);
	struct np_conn_meta fresh = {};

	if (oldstate == TCP_CLOSE && newstate == TCP_SYN_SENT) {
		fill_current_proc(&fresh, now, NP_DIR_OUTBOUND);
		if (bpf_map_update_elem(&conn_meta, &sk_key, &fresh, BPF_ANY) != 0)
			record_drop(NP_DROP_MAP_FULL);
		meta = &fresh;
	}

	if (newstate != TCP_SYN_SENT && newstate != TCP_ESTABLISHED &&
	    newstate != TCP_CLOSE && newstate != TCP_CLOSE_WAIT && newstate != TCP_FIN_WAIT1)
		return 0;

	__u32 pid = meta ? meta->pid : 0;
	__u64 cgid = meta ? meta->cgroup_id : 0;
	if (!pass_filters(cfg, pid, cgid, t->sport, t->dport, t->family, t->saddr, t->daddr))
		return 0;

	__u8 ev_flags = extra_flags;
	bool is_close = (newstate == TCP_CLOSE);
	if (!is_close && !pass_sample(cfg, &ev_flags))
		return 0;

	int rc = emit_tcp_event(
		sk, t, meta,
		is_close ? NP_EVENT_TCP_CLOSE : NP_EVENT_TCP_STATE,
		oldstate, newstate, 0, 0, ev_flags,
		is_close ? NP_DROP_TCP_CLOSE : NP_DROP_TCP_STATE, now);

	if (is_close && meta && meta != &fresh) {
		if (rc == 0)
			meta->closed_emitted = 1;
		else
			bpf_map_delete_elem(&conn_meta, &sk_key);
	}
	return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
	if (ctx->protocol != NP_PROTO_TCP)
		return 0;
	struct np_tuple t = { .family = (__u8)ctx->family, .sport = ctx->sport, .dport = ctx->dport };
	if (t.family == AF_INET) {
		__builtin_memcpy(t.saddr, ctx->saddr, 4);
		__builtin_memcpy(t.daddr, ctx->daddr, 4);
	} else if (t.family == AF_INET6) {
		__builtin_memcpy(t.saddr, ctx->saddr_v6, 16);
		__builtin_memcpy(t.daddr, ctx->daddr_v6, 16);
	}
	return handle_tcp_state_common((const struct sock *)ctx->skaddr,
				       (__u8)ctx->oldstate, (__u8)ctx->newstate, &t, 0);
}

SEC("kprobe/tcp_set_state")
int handle_tcp_set_state(struct pt_regs *ctx)
{
	const struct sock *sk = (const struct sock *)PT_REGS_PARM1(ctx);
	int newstate = (int)PT_REGS_PARM2(ctx);
	if (!sk)
		return 0;
	__u8 oldstate = 0;
	struct np_tuple t = {};
	BPF_CORE_READ_INTO(&oldstate, sk, __sk_common.skc_state);
	read_sock_tuple(sk, &t);
	return handle_tcp_state_common(sk, oldstate, (__u8)newstate, &t, NP_FLAG_KPROBE_FALLBACK);
}

/* ---- TCP 被动建连（accept） ---- */

SEC("kretprobe/inet_csk_accept")
int handle_inet_csk_accept(struct pt_regs *ctx)
{
	const struct sock *sk = (const struct sock *)PT_REGS_RC(ctx);
	if (!sk)
		return 0;
	struct np_tuple t = {};
	read_sock_tuple(sk, &t);
	if (t.family != AF_INET && t.family != AF_INET6)
		return 0;

	__u64 sk_key = (__u64)sk;
	__u64 now = bpf_ktime_get_ns();
	struct np_conn_meta meta = {};
	fill_current_proc(&meta, now, NP_DIR_INBOUND);
	if (bpf_map_update_elem(&conn_meta, &sk_key, &meta, BPF_ANY) != 0)
		record_drop(NP_DROP_MAP_FULL);

	struct np_filter_cfg *cfg = get_cfg();
	if (!pass_filters(cfg, meta.pid, meta.cgroup_id, t.sport, t.dport, t.family, t.saddr, t.daddr))
		return 0;
	__u8 ev_flags = 0;
	if (!pass_sample(cfg, &ev_flags))
		return 0;

	emit_tcp_event(sk, &t, &meta, NP_EVENT_TCP_ACCEPT, 0, TCP_ESTABLISHED, 0, 0,
		       ev_flags, NP_DROP_TCP_ACCEPT, now);
	return 0;
}

/* ---- TCP 重传（Tracepoint 与 Kprobe 降级路径） ---- */

static __always_inline int handle_retrans_common(
	const struct sock *sk, __u8 state, const struct np_tuple *t, __s32 err, __u8 extra_flags)
{
	if (!sk || (t->family != AF_INET && t->family != AF_INET6))
		return 0;
	struct np_filter_cfg *cfg = get_cfg();
	if (cfg && (cfg->flags & NP_CFG_CONNECTIONS_ONLY))
		return 0;

	__u64 sk_key = (__u64)sk;
	struct np_conn_meta *meta = bpf_map_lookup_elem(&conn_meta, &sk_key);
	if (meta)
		__sync_fetch_and_add(&meta->retrans_count, 1);

	__u32 pid = meta ? meta->pid : 0;
	__u64 cgid = meta ? meta->cgroup_id : 0;
	if (!pass_filters(cfg, pid, cgid, t->sport, t->dport, t->family, t->saddr, t->daddr))
		return 0;
	__u8 ev_flags = extra_flags;
	if (!pass_sample(cfg, &ev_flags))
		return 0;

	emit_tcp_event(sk, t, meta, NP_EVENT_TCP_RETRANSMIT, 0, state, err, 0,
		       ev_flags, NP_DROP_TCP_RETRANSMIT, bpf_ktime_get_ns());
	return 0;
}

SEC("tracepoint/tcp/tcp_retransmit_skb")
int handle_tcp_retransmit_skb(struct trace_event_raw_tcp_retransmit_skb *ctx)
{
	struct np_tuple t = { .family = (__u8)ctx->family, .sport = ctx->sport, .dport = ctx->dport };
	if (t.family == AF_INET) {
		__builtin_memcpy(t.saddr, ctx->saddr, 4);
		__builtin_memcpy(t.daddr, ctx->daddr, 4);
	} else if (t.family == AF_INET6) {
		__builtin_memcpy(t.saddr, ctx->saddr_v6, 16);
		__builtin_memcpy(t.daddr, ctx->daddr_v6, 16);
	}
	return handle_retrans_common((const struct sock *)ctx->skaddr, (__u8)ctx->state, &t, ctx->err, 0);
}

SEC("kprobe/tcp_retransmit_skb")
int handle_kprobe_tcp_retransmit_skb(struct pt_regs *ctx)
{
	const struct sock *sk = (const struct sock *)PT_REGS_PARM1(ctx);
	if (!sk)
		return 0;
	__u8 state = 0;
	struct np_tuple t = {};
	BPF_CORE_READ_INTO(&state, sk, __sk_common.skc_state);
	read_sock_tuple(sk, &t);
	return handle_retrans_common(sk, state, &t, 0, NP_FLAG_KPROBE_FALLBACK);
}

/* ---- TCP RTT 与字节采样（kprobe/tcp_rcv_established 及可选 tcp:tcp_probe） ---- */

static __always_inline int handle_rtt_common(const struct sock *sk, __u32 override_srtt)
{
	if (!sk)
		return 0;
	struct np_filter_cfg *cfg = get_cfg();
	if (cfg && ((cfg->flags & NP_CFG_CONNECTIONS_ONLY) || !(cfg->flags & NP_CFG_RTT_ENABLED)))
		return 0;

	__u64 sk_key = (__u64)sk;
	struct np_conn_meta *meta = bpf_map_lookup_elem(&conn_meta, &sk_key);
	if (!meta)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 min_iv = (cfg && cfg->rtt_min_interval_ns > 0) ? cfg->rtt_min_interval_ns : NP_DEFAULT_RTT_INTERVAL_NS;
	if (meta->last_rtt_ns != 0 && (now - meta->last_rtt_ns) < min_iv)
		return 0;
	meta->last_rtt_ns = now;

	struct np_tuple t = {};
	read_sock_tuple(sk, &t);
	if (t.family != AF_INET && t.family != AF_INET6)
		return 0;
	if (!pass_filters(cfg, meta->pid, meta->cgroup_id, t.sport, t.dport, t.family, t.saddr, t.daddr))
		return 0;
	__u8 ev_flags = 0;
	if (!pass_sample(cfg, &ev_flags))
		return 0;

	emit_tcp_event(sk, &t, meta, NP_EVENT_TCP_RTT, 0, TCP_ESTABLISHED, 0, override_srtt,
		       ev_flags, NP_DROP_TCP_RTT, now);
	return 0;
}

SEC("kprobe/tcp_rcv_established")
int handle_tcp_rcv_established(struct pt_regs *ctx)
{
	return handle_rtt_common((const struct sock *)PT_REGS_PARM1(ctx), 0);
}

SEC("tracepoint/tcp/tcp_probe")
int handle_tcp_probe(struct trace_event_raw_tcp_probe *ctx)
{
	return handle_rtt_common((const struct sock *)ctx->skaddr, ctx->srtt);
}

/* ---- TCP 连接销毁清理 ---- */

SEC("tracepoint/tcp/tcp_destroy_sock")
int handle_tcp_destroy_sock(struct trace_event_raw_tcp_event_sk *ctx)
{
	const struct sock *sk = (const struct sock *)ctx->skaddr;
	if (!sk)
		return 0;
	__u64 sk_key = (__u64)sk;
	struct np_conn_meta *meta = bpf_map_lookup_elem(&conn_meta, &sk_key);
	if (!meta)
		return 0;
	if (meta->closed_emitted) {
		bpf_map_delete_elem(&conn_meta, &sk_key);
		return 0;
	}

	struct np_tuple t = { .family = (__u8)ctx->family, .sport = ctx->sport, .dport = ctx->dport };
	if (t.family == AF_INET) {
		__builtin_memcpy(t.saddr, ctx->saddr, 4);
		__builtin_memcpy(t.daddr, ctx->daddr, 4);
	} else if (t.family == AF_INET6) {
		__builtin_memcpy(t.saddr, ctx->saddr_v6, 16);
		__builtin_memcpy(t.daddr, ctx->daddr_v6, 16);
	} else {
		bpf_map_delete_elem(&conn_meta, &sk_key);
		return 0;
	}

	struct np_filter_cfg *cfg = get_cfg();
	if (pass_filters(cfg, meta->pid, meta->cgroup_id, t.sport, t.dport, t.family, t.saddr, t.daddr))
		emit_tcp_event(sk, &t, meta, NP_EVENT_TCP_CLOSE, 0, TCP_CLOSE, 0, 0, 0,
			       NP_DROP_TCP_CLOSE, bpf_ktime_get_ns());

	bpf_map_delete_elem(&conn_meta, &sk_key);
	return 0;
}

/* ---- UDP DNS 采集 ---- */

static __always_inline const void *get_msg_user_buf(const struct msghdr *msg)
{
	__u8 iter_type = 0;
	__u64 offset = 0;
	BPF_CORE_READ_INTO(&iter_type, msg, msg_iter.iter_type);
	BPF_CORE_READ_INTO(&offset, msg, msg_iter.iov_offset);

	if (iter_type == ITER_UBUF) {
		const void *ubuf = NULL;
		BPF_CORE_READ_INTO(&ubuf, msg, msg_iter.ubuf);
		return ubuf ? ((const char *)ubuf + offset) : NULL;
	}
	if (iter_type == ITER_IOVEC) {
		const struct iovec *iov = NULL;
		const void *base = NULL;
		BPF_CORE_READ_INTO(&iov, msg, msg_iter.__iov);
		if (!iov)
			return NULL;
		BPF_CORE_READ_INTO(&base, iov, iov_base);
		return base ? ((const char *)base + offset) : NULL;
	}
	return NULL;
}

static __always_inline int handle_udp_send_common(struct sock *sk, struct msghdr *msg, size_t len)
{
	if (!sk || !msg || len < sizeof(struct np_dns_hdr))
		return 0;
	struct np_filter_cfg *cfg = get_cfg();
	if (cfg && ((cfg->flags & NP_CFG_CONNECTIONS_ONLY) || !(cfg->flags & NP_CFG_DNS_ENABLED)))
		return 0;

	__u32 zero = 0;
	struct np_dns_meta *meta = bpf_map_lookup_elem(&dns_scratch, &zero);
	if (!meta)
		return 0;
	__builtin_memset(meta, 0, sizeof(*meta));

	__u16 dns_port = (cfg && cfg->dns_port > 0) ? cfg->dns_port : NP_DEFAULT_DNS_PORT;
	void *msg_name = NULL;
	int msg_namelen = 0;
	BPF_CORE_READ_INTO(&msg_name, msg, msg_name);
	BPF_CORE_READ_INTO(&msg_namelen, msg, msg_namelen);

	if (msg_name && msg_namelen >= (int)sizeof(struct sockaddr_in)) {
		__u16 sa_fam = 0;
		bpf_probe_read_kernel(&sa_fam, sizeof(sa_fam), msg_name);
		if (sa_fam == AF_INET) {
			struct sockaddr_in sin = {};
			bpf_probe_read_kernel(&sin, sizeof(sin), msg_name);
			meta->family = AF_INET;
			meta->resolver_port = bpf_ntohs(sin.sin_port);
			__builtin_memcpy(meta->resolver_addr, &sin.sin_addr.s_addr, 4);
		} else if (sa_fam == AF_INET6 && msg_namelen >= (int)sizeof(struct sockaddr_in6)) {
			struct sockaddr_in6 sin6 = {};
			bpf_probe_read_kernel(&sin6, sizeof(sin6), msg_name);
			meta->family = AF_INET6;
			meta->resolver_port = bpf_ntohs(sin6.sin6_port);
			__builtin_memcpy(meta->resolver_addr, sin6.sin6_addr.in6_u.u6_addr8, 16);
		}
	}

	if (meta->resolver_port == 0) {
		__u16 sk_fam = 0;
		__be16 sk_dport = 0;
		BPF_CORE_READ_INTO(&sk_fam, sk, __sk_common.skc_family);
		BPF_CORE_READ_INTO(&sk_dport, sk, __sk_common.skc_dport);
		meta->family = (__u8)sk_fam;
		meta->resolver_port = bpf_ntohs(sk_dport);
		if (meta->family == AF_INET)
			BPF_CORE_READ_INTO(&meta->resolver_addr, sk, __sk_common.skc_daddr);
		else if (meta->family == AF_INET6)
			BPF_CORE_READ_INTO(&meta->resolver_addr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}

	if (meta->resolver_port != dns_port || (meta->family != AF_INET && meta->family != AF_INET6))
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	meta->pid = (__u32)(pid_tgid >> 32);
	meta->tid = (__u32)pid_tgid;
	meta->cgroup_id = bpf_get_current_cgroup_id();
	meta->query_ns = bpf_ktime_get_ns();
	BPF_CORE_READ_INTO(&meta->sport, sk, __sk_common.skc_num);
	bpf_get_current_comm(meta->comm, sizeof(meta->comm));

	if (!pass_filters(cfg, meta->pid, meta->cgroup_id, meta->sport, meta->resolver_port,
			  meta->family, NULL, meta->resolver_addr))
		return 0;

	struct np_dns_key key = { .sock_ptr = (__u64)sk };
	const void *ubuf = get_msg_user_buf(msg);
	if (ubuf) {
		struct np_dns_hdr hdr = {};
		if (bpf_probe_read_user(&hdr, sizeof(hdr), ubuf) == 0) {
			if (bpf_ntohs(hdr.flags) & 0x8000)
				return 0;
			key.txid = bpf_ntohs(hdr.txid);
			if (cfg && (cfg->flags & NP_CFG_CAPTURE_QNAME) && len > sizeof(struct np_dns_hdr)) {
				__u32 qlen = (__u32)(len - sizeof(struct np_dns_hdr));
				if (qlen > NP_DNS_QNAME_MAX)
					qlen = NP_DNS_QNAME_MAX;
				if (qlen > 0 && qlen <= NP_DNS_QNAME_MAX &&
				    bpf_probe_read_user(meta->qname_raw, qlen,
							(const char *)ubuf + sizeof(struct np_dns_hdr)) == 0) {
					meta->qname_len = (__u8)qlen;
					meta->flags |= NP_FLAG_HAS_QNAME;
				}
			}
		}
	}

	if (bpf_map_update_elem(&dns_inflight, &key, meta, BPF_ANY) != 0)
		record_drop(NP_DROP_MAP_FULL);
	return 0;
}

SEC("kprobe/udp_sendmsg")
int handle_udp_sendmsg(struct pt_regs *ctx)
{
	return handle_udp_send_common(
		(struct sock *)PT_REGS_PARM1(ctx),
		(struct msghdr *)PT_REGS_PARM2(ctx),
		(size_t)PT_REGS_PARM3(ctx));
}

SEC("kprobe/udpv6_sendmsg")
int handle_udpv6_sendmsg(struct pt_regs *ctx)
{
	return handle_udp_send_common(
		(struct sock *)PT_REGS_PARM1(ctx),
		(struct msghdr *)PT_REGS_PARM2(ctx),
		(size_t)PT_REGS_PARM3(ctx));
}

SEC("kprobe/skb_consume_udp")
int handle_skb_consume_udp(struct pt_regs *ctx)
{
	struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
	struct sk_buff *skb = (struct sk_buff *)PT_REGS_PARM2(ctx);
	if (!sk || !skb)
		return 0;

	struct np_filter_cfg *cfg = get_cfg();
	if (cfg && ((cfg->flags & NP_CFG_CONNECTIONS_ONLY) || !(cfg->flags & NP_CFG_DNS_ENABLED)))
		return 0;

	__u16 dns_port = (cfg && cfg->dns_port > 0) ? cfg->dns_port : NP_DEFAULT_DNS_PORT;
	unsigned char *head = NULL;
	__u16 thoff = 0;
	BPF_CORE_READ_INTO(&head, skb, head);
	BPF_CORE_READ_INTO(&thoff, skb, transport_header);
	if (!head || thoff == (__u16)~0U)
		return 0;

	struct udphdr uh = {};
	if (bpf_probe_read_kernel(&uh, sizeof(uh), head + thoff) != 0)
		return 0;
	if (bpf_ntohs(uh.source) != dns_port ||
	    bpf_ntohs(uh.len) < sizeof(struct udphdr) + sizeof(struct np_dns_hdr))
		return 0;

	struct np_dns_hdr hdr = {};
	if (bpf_probe_read_kernel(&hdr, sizeof(hdr), head + thoff + sizeof(struct udphdr)) != 0)
		return 0;
	__u16 hflags = bpf_ntohs(hdr.flags);
	if (!(hflags & 0x8000))
		return 0;

	__u16 txid = bpf_ntohs(hdr.txid);
	struct np_dns_key key = { .sock_ptr = (__u64)sk, .txid = txid };
	struct np_dns_meta *meta = bpf_map_lookup_elem(&dns_inflight, &key);
	if (!meta) {
		key.txid = 0;
		meta = bpf_map_lookup_elem(&dns_inflight, &key);
		if (!meta)
			return 0;
	}

	__u8 ev_flags = meta->flags;
	if (!pass_sample(cfg, &ev_flags)) {
		bpf_map_delete_elem(&dns_inflight, &key);
		return 0;
	}

	struct np_dns_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		record_drop(NP_DROP_DNS);
		bpf_map_delete_elem(&dns_inflight, &key);
		return 0;
	}

	__u64 now = bpf_ktime_get_ns();
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->event_type = NP_EVENT_DNS;
	ev->family = meta->family;
	ev->protocol = NP_PROTO_UDP;
	ev->flags = ev_flags;
	ev->rcode = (__u8)(hflags & 0x0F);
	ev->qname_len = meta->qname_len;
	ev->timestamp_ns = now;
	ev->cgroup_id = meta->cgroup_id;
	ev->duration_ns = now > meta->query_ns ? (now - meta->query_ns) : 0;
	ev->pid = meta->pid;
	ev->tid = meta->tid;
	ev->txid = txid;
	ev->sport = meta->sport;
	ev->resolver_port = meta->resolver_port;
	__builtin_memcpy(ev->resolver_addr, meta->resolver_addr, 16);
	__builtin_memcpy(ev->comm, meta->comm, NP_COMM_LEN);
	if (meta->qname_len > 0)
		__builtin_memcpy(ev->qname_raw, meta->qname_raw, NP_DNS_QNAME_MAX);

	bpf_ringbuf_submit(ev, 0);
	bpf_map_delete_elem(&dns_inflight, &key);
	return 0;
}
