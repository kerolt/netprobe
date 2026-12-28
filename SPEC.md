# netprobe 技术规格说明书（SPEC）

`netprobe` 是面向单台 Linux 主机或 Kubernetes 节点的网络观测探针，Go module 为 `github.com/kerolt/netprobe`。它使用 eBPF CO-RE（Compile Once – Run Everywhere）在内核采集网络事件，使用 Go 在用户态聚合、存储和查询，最终交付单个无 CGO 依赖的可执行文件。

## 1. 目标与范围

### 1.1 回答的核心问题

`netprobe` 用于回答单机网络排障中的五个具体问题：

1. 哪个进程或 cgroup 在什么时间向哪个地址和端口发起或接受了连接，以及是否失败。
2. 一次 TCP 建连握手和 RTT（Round-Trip Time，往返时延）分别是多少。
3. 哪条连接、哪个进程或哪个容器发生了 TCP 重传。
4. 哪一次 DNS 查询响应慢或返回非 `NOERROR` 状态码，使用了哪个 resolver。
5. 某个进程或容器在统计窗口内的 TCP 收发字节数是多少。

### 1.2 功能范围

- **连接生命周期**：采集 TCP `connect`、`accept`、状态迁移和 `close` 事件。字段包含 `pid`、`tid`、`comm`、`cgroup_id`、`cgroup_path`（含可选的容器与 Pod 解析信息）、源/目标地址与端口、地址族、协议、方向、开始与结束时间、握手耗时、失败状态与内核错误码。
- **连接质量**：采集连接 RTT 样本（`srtt_us`）、重传次数、连接持续时间、发送字节数和接收字节数。
- **DNS 观测**：采集 UDP DNS 查询到响应的耗时、resolver 地址与端口、`rcode` 和事务 ID（`txid`）。域名（`qname`）默认关闭，开启后作为可选字段记录。
- **过滤与限额**：支持按 `cgroup`、`pid`、端口、IPv4/IPv6 CIDR 前缀过滤；支持事件采样与 RTT 限频；可配置 BPF map 容量上限与 ringbuf 大小；按采集路径记录内核态和用户态丢弃事件数；支持关闭 DNS 或仅采集连接生命周期。
- **存储与查询**：内存维护活跃连接表，SQLite（WAL 模式，纯 Go 驱动 `modernc.org/sqlite`）保存最近一段时间的历史记录并按 TTL 定期清理。支持按时间范围、进程、cgroup、目标端口、地址前缀和 DNS 状态码查询。
- **输出入口**：CLI（`run`、`top`、`query`、`dns`、`self-check`、`version`）、Prometheus `/metrics`、HTTP `/api/v1/...` 与只读 HTML 汇总页、JSONL 实时事件流。
- **部署与自检**：提供 `systemd` unit、容器与 Kubernetes DaemonSet 运行示例、YAML 配置文件。启动前执行环境检查，对缺失的 BTF、内核版本、tracepoint、capabilities 或权限输出明确报错。

### 1.3 范围之外

以下能力不在本项目范围内：

- L7 协议解析与 TLS 明文/握手深度解析（DNS 头部与可选 QNAME 元数据除外）。
- 全量抓包（pcap 录制与回放）。
- 跨节点、集群范围的中心化聚合。
- 用户鉴权、多租户与 RBAC 权限管理。
- Windows 和 macOS 平台支持。

---

## 2. 系统架构与数据流

BPF 程序只在内核执行轻量过滤、连接元信息关联、限频与事件写入，不做阻塞操作和复杂协议解析。用户态通过单通道批量读取 ringbuf，再分发给活跃表、Prometheus 指标、SQLite 批量写入器和 JSONL 事件流。

```mermaid
flowchart LR
    subgraph Kernel["Linux 内核（eBPF CO-RE）"]
        TP1["sock:inet_sock_set_state<br/>(fallback: kprobe/tcp_set_state)"]
        KP1["kretprobe/inet_csk_accept"]
        TP2["tcp:tcp_retransmit_skb<br/>(fallback: kprobe/tcp_retransmit_skb)"]
        KP2["kprobe/tcp_rcv_established<br/>(可选: tcp:tcp_probe)"]
        TP3["tcp:tcp_destroy_sock"]
        KP3["kprobe/udp_sendmsg + udpv6_sendmsg<br/>kprobe/skb_consume_udp"]

        CMAP[("BPF Map: conn_meta<br/>LRU Hash")]
        DMAP[("BPF Map: dns_inflight<br/>LRU Hash")]
        FMAP[("BPF Map: filter_cfg<br/>Array[1]")]
        DROP[("BPF Map: drop_stats<br/>PerCPU Array")]
        RB[("BPF RingBuf: events")]

        TP1 & KP1 & TP2 & KP2 & TP3 --> CMAP
        KP3 --> DMAP
        FMAP -.配置/过滤.-> TP1 & KP1 & TP2 & KP2 & TP3 & KP3
        TP1 & KP1 & TP2 & KP2 & TP3 & KP3 --> RB
        TP1 & KP1 & TP2 & KP2 & TP3 & KP3 -.写入失败计数.-> DROP
    end

    subgraph Userspace["Go 单一二进制（netprobe）"]
        COL["Collector<br/>ringbuf 批量读取 + ABI 解码"]
        CGR["Cgroup Resolver<br/>cgroup_id -> 路径 / 容器信息缓存"]
        AGG["Aggregator<br/>活跃连接表 + 进程/cgroup 汇总 + 采样/基数保护"]
        PROM["Prometheus Exporter<br/>/metrics"]
        STORE["SQLite Store<br/>WAL 批量写入 + TTL 清理"]
        HUB["JSONL Stream Hub<br/>文件/stdout + SSE/NDJSON"]
        HTTP["HTTP Server<br/>/api/v1/... + / 汇总页"]
        CLI["CLI<br/>run / top / query / dns / self-check"]

        RB --> COL
        DROP -.周期读取.-> COL
        COL --> CGR --> AGG
        AGG --> PROM
        AGG --> STORE
        AGG --> HUB
        STORE --> HTTP
        AGG --> HTTP
        PROM --> HTTP
        HUB --> HTTP
        HTTP -.远程/本地调用.-> CLI
        STORE -.直连只读查询.-> CLI
    end
```

### 2.1 代码组织与规模控制

目标规模控制在 3,000～5,000 行 Go 代码和 400～800 行 BPF C 代码，模块划分如下：

| 路径 | 职责 | 预计代码行数 |
|---|---|---|
| `bpf/include/netprobe_events.h` | 内核态与用户态共享的单一事件 ABI 与常量定义 | 120～160 行 C |
| `bpf/netprobe.bpf.c` | TCP 生命周期、重传、RTT 和 UDP DNS 采集程序 | 350～600 行 C |
| `cmd/netprobe/` | CLI 入口和子命令解析（`run`、`top`、`query`、`dns`、`self-check`、`version`） | 450～650 行 Go |
| `internal/config/` | YAML 配置加载、默认值和校验 | 200～300 行 Go |
| `internal/preflight/` | 内核版本、BTF、tracepoint、cgroup2 和 capabilities 检查 | 200～300 行 Go |
| `internal/bpf/` | `bpf2go` 生成绑定、探针加载、tracepoint 到 kprobe 降级、ringbuf 读取 | 450～650 行 Go |
| `internal/events/` | 统一领域事件结构、DNS QNAME 线格式解码、JSONL 编码 | 250～350 行 Go |
| `internal/cgroup/` | `cgroup_id` 到 cgroup v2 路径映射、LRU 缓存、容器/Pod 标识提取 | 200～300 行 Go |
| `internal/aggregator/` | 活跃连接表、握手/RTT/字节统计、过滤、基数保护和快照导出 | 550～750 行 Go |
| `internal/storage/` | SQLite WAL 存储、批量写入、条件查询与 TTL 清理 | 450～600 行 Go |
| `internal/metrics/` | Prometheus 指标注册、更新与基数保护 | 250～350 行 Go |
| `internal/api/` | HTTP `/api/v1/...`、`/healthz`、`/metrics`、NDJSON 流和只读 HTML 汇总页 | 500～700 行 Go |
| `internal/tui/` | `netprobe top` 实时终端渲染 | 300～400 行 Go |

---

## 3. 探针挂载点与降级策略

### 3.1 挂载点清单

| 观测目标 | 主挂载点 | 降级/替代挂载点 | 进程与 cgroup 归属方式 |
|---|---|---|---|
| TCP 状态变化与主动建连 | `tracepoint/sock/inet_sock_set_state` | `kprobe/tcp_set_state` | `TCP_CLOSE -> TCP_SYN_SENT` 位于调用进程上下文，记录 `pid/tid/cgroup_id/comm` 到 `conn_meta` |
| TCP 被动建连（`accept`） | `kretprobe/inet_csk_accept` | 无（缺失时仅依赖状态事件，归属标记为未知） | `accept()` 返回时位于服务端进程上下文，回填或覆盖 `conn_meta` |
| TCP 重传 | `tracepoint/tcp/tcp_retransmit_skb` | `kprobe/tcp_retransmit_skb` | 通过 `skaddr` 查询 `conn_meta`；若缺失则记 `pid=0` |
| TCP RTT 与活跃流量采样 | `kprobe/tcp_rcv_established` | `tracepoint/tcp/tcp_probe`（可通过配置切换） | 通过 `sk` 查询 `conn_meta`，按 `rtt_min_interval_ns` 限频读取 `srtt_us >> 3`、`bytes_sent`、`bytes_received` |
| TCP 连接关闭与汇总 | `tracepoint/tcp/tcp_destroy_sock` | 状态机中 `newstate == TCP_CLOSE` | 读取 `conn_meta` 和最终字节/RTT/`sk_err`，发出 `CLOSE` 事件并清理 `conn_meta` |
| UDP DNS 查询与响应 | `kprobe/udp_sendmsg`、`kprobe/udpv6_sendmsg`、`kprobe/skb_consume_udp` | 可通过配置关闭（`dns.enabled: false`） | 发送侧记录 `(sk, txid) -> query_meta`；`skb_consume_udp` 匹配 `udphdr.source == dns_port` 与 `txid`，计算耗时并提取 `rcode` |

### 3.2 关键内核细节约定

1. **软中断上下文归属**：`inet_sock_set_state` 在接收包驱动的状态切换（例如 `SYN_SENT -> ESTABLISHED`、`ESTABLISHED -> CLOSE_WAIT`）中运行于 softirq 上下文，此时 `bpf_get_current_pid_tgid()` 不是连接所属进程。所有非发起/接受阶段必须优先使用 `conn_meta[sk]` 中缓存的进程信息。
2. **RTT 单位口径**：Linux `struct tcp_sock.srtt_us` 以 1/8 微秒为单位存储，BPF 侧统一执行 `srtt_us >> 3` 转为微秒后再写入事件。
3. **字节数口径**：`bytes_tx` 读取 `tcp_sock.bytes_sent`（旧内核缺失该字段时通过 `BPF_CORE_READ` 兼容降级读取 `bytes_acked`），`bytes_rx` 读取 `tcp_sock.bytes_received`。用户态通过差值更新累计计数器，避免连接关闭时重复计算。
4. **DNS 响应匹配**：`udp_sendmsg` / `udpv6_sendmsg` 从 `msg->msg_name`（未连接套接字）或 `sk->__sk_common`（已连接套接字）提取 resolver 地址和端口。目标端口匹配配置的 `dns.port`（默认 53）时，通过 `bpf_core_field_exists` 兼容 `iov_iter` 的 `ITER_UBUF`（Linux 6.0+）和 `ITER_IOVEC` 读取 DNS 头部 12 字节及可选的原始 QNAME（最多 128 字节）。响应侧在 `kprobe/skb_consume_udp` 中读取 `skb->head + skb->transport_header` 处的 `udphdr` 和 DNS 响应头，提取 `txid` 与 `rcode = flags & 0x0F`。
5. **QNAME 解析位置**：BPF 侧只复制原始线格式字节，不做循环解包或域名校验；用户态在 `internal/events` 中解码为点分域名。默认配置下 `capture_dns_qname = false`，BPF 侧不复制 QNAME，`qname_len = 0`。

---

## 4. 事件 ABI 约定（单一定义源）

所有 BPF 与 Go 共享的事件结构和枚举统一定义在 `bpf/include/netprobe_events.h`，并通过 `bpf2go` 自动生成对应 Go 类型，严禁在 Go 侧手写重复的二进制布局结构体。

### 4.1 事件类型与标志位

```c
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
```

### 4.2 TCP 事件结构（128 字节，自然对齐，无隐式填充）

```c
struct np_tcp_event {
    __u8  event_type;      /* offset 0:  enum np_event_type (1..5) */
    __u8  family;          /* offset 1:  AF_INET(2) 或 AF_INET6(10) */
    __u8  protocol;        /* offset 2:  IPPROTO_TCP(6) */
    __u8  flags;           /* offset 3:  enum np_event_flags 位掩码 */
    __u8  direction;       /* offset 4:  enum np_direction */
    __u8  old_state;       /* offset 5:  原 TCP 状态 */
    __u8  new_state;       /* offset 6:  新/当前 TCP 状态 */
    __u8  _pad0;           /* offset 7:  显式零填充 */
    __u64 timestamp_ns;    /* offset 8:  事件发生时的 bpf_ktime_get_ns() */
    __u64 cgroup_id;       /* offset 16: cgroup v2 inode ID */
    __u64 sock_ptr;        /* offset 24: struct sock* 指针，作为连接唯一键 */
    __u64 start_ns;        /* offset 32: 建连起始 ktime_ns，未知时为 0 */
    __u64 bytes_tx;        /* offset 40: 连接累计发送字节数 */
    __u64 bytes_rx;        /* offset 48: 连接累计接收字节数 */
    __u32 pid;             /* offset 56: 用户态 PID（tgid） */
    __u32 tid;             /* offset 60: 内核线程 ID */
    __u32 srtt_us;         /* offset 64: 平滑 RTT（微秒） */
    __u32 retrans_count;   /* offset 68: 该连接累计观测重传次数 */
    __s32 err;             /* offset 72: 正值 errno / sk_err，无错误时为 0 */
    __u16 sport;           /* offset 76: 源端口（主机字节序） */
    __u16 dport;           /* offset 78: 目标端口（主机字节序） */
    __u8  saddr[16];       /* offset 80: IPv4 占前 4 字节，IPv6 占 16 字节 */
    __u8  daddr[16];       /* offset 96: IPv4 占前 4 字节，IPv6 占 16 字节 */
    __u8  comm[16];        /* offset 112: 进程名（以 NUL 结尾） */
}; /* 总大小 128 字节 */
```

### 4.3 DNS 事件结构（208 字节，自然对齐，无隐式填充）

```c
#define NP_DNS_QNAME_MAX 128

struct np_dns_event {
    __u8  event_type;               /* offset 0:  NP_EVENT_DNS(6) */
    __u8  family;                   /* offset 1:  AF_INET(2) 或 AF_INET6(10) */
    __u8  protocol;                 /* offset 2:  IPPROTO_UDP(17) */
    __u8  flags;                    /* offset 3:  enum np_event_flags 位掩码 */
    __u8  rcode;                    /* offset 4:  DNS 响应码（0=NOERROR, 2=SERVFAIL, 3=NXDOMAIN...） */
    __u8  qname_len;                /* offset 5:  qname_raw 有效长度，未启用时为 0 */
    __u16 qtype;                    /* offset 6:  DNS QTYPE（主机字节序，可选，未知为 0） */
    __u64 timestamp_ns;             /* offset 8:  响应接收时的 bpf_ktime_get_ns() */
    __u64 cgroup_id;                /* offset 16: cgroup v2 inode ID */
    __u64 duration_ns;              /* offset 24: 响应时间减去查询时间（纳秒） */
    __u32 pid;                      /* offset 32: 发起查询的用户态 PID */
    __u32 tid;                      /* offset 36: 发起查询的线程 ID */
    __u16 txid;                     /* offset 40: DNS 事务 ID（主机字节序） */
    __u16 sport;                    /* offset 42: 本地源端口（主机字节序） */
    __u16 resolver_port;            /* offset 44: Resolver 端口（主机字节序） */
    __u16 _pad0;                    /* offset 46: 显式零填充 */
    __u8  resolver_addr[16];        /* offset 48: Resolver IP（IPv4 占前 4 字节） */
    __u8  comm[16];                 /* offset 64: 进程名 */
    __u8  qname_raw[NP_DNS_QNAME_MAX]; /* offset 80: 原始 DNS 线格式 QNAME */
}; /* 总大小 208 字节 */
```

### 4.4 BPF 过滤配置结构（`filter_cfg` Map）

```c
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

struct np_filter_cfg {
    __u64 target_cgroup_id;
    __u64 rtt_min_interval_ns;
    __u32 flags;
    __u32 target_pid;
    __u32 sample_rate_ppm; /* 1..1000000，1000000 表示全量采集 */
    __u32 ipv4_prefix;     /* 网络字节序 */
    __u32 ipv4_mask;       /* 网络字节序 */
    __u16 target_port;     /* 主机字节序，匹配 sport 或 dport */
    __u16 dns_port;        /* 主机字节序，默认 53 */
};
```

编译期通过 `_Static_assert` 校验结构体大小（`sizeof(struct np_tcp_event) == 128`、`sizeof(struct np_dns_event) == 208`），Go 单元测试同样校验 `unsafe.Sizeof` 与字段解码一致性。

---

## 5. Prometheus 指标约定

所有指标以 `netprobe_` 为固定前缀，暴露在 HTTP `/metrics`。为防止高基数拖垮内存，指标标签不包含远程 IP、源端口或 PID；当 `(comm, cgroup)` 组合超过配置上限（`metrics.max_label_groups`，默认 500）时，新组合自动折叠为 `comm="_other", cgroup="_other"`。

| 指标名 | 类型 | 标签 | 说明与桶定义 |
|---|---|---|---|
| `netprobe_tcp_connections_total` | Counter | `direction`, `status`, `comm`, `cgroup` | TCP 连接事件计数。`direction` 为 `outbound`/`inbound`/`unknown`，`status` 为 `established`/`closed`/`failed` |
| `netprobe_tcp_active_connections` | Gauge | `direction`, `comm`, `cgroup` | 当前活跃 TCP 连接数 |
| `netprobe_tcp_handshake_duration_seconds` | Histogram | `direction`, `comm`, `cgroup` | 主动建连握手耗时（`SYN_SENT -> ESTABLISHED`）。桶：`[0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5]` |
| `netprobe_tcp_rtt_seconds` | Histogram | `comm`, `cgroup` | TCP RTT 样本分布。桶：`[0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5]` |
| `netprobe_tcp_retransmits_total` | Counter | `comm`, `cgroup` | TCP 重传次数 |
| `netprobe_tcp_bytes_total` | Counter | `direction`, `comm`, `cgroup` | TCP 流量字节数。`direction` 为 `tx` 或 `rx` |
| `netprobe_dns_queries_total` | Counter | `rcode`, `resolver`, `comm`, `cgroup` | DNS 查询次数。`rcode` 使用标准名（如 `NOERROR`、`NXDOMAIN`、`SERVFAIL`） |
| `netprobe_dns_query_duration_seconds` | Histogram | `rcode`, `resolver`, `comm`, `cgroup` | DNS 查询耗时分布。桶：`[0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5]` |
| `netprobe_events_total` | Counter | `type` | 用户态成功解码的事件总数。`type` 为 `tcp_state`/`tcp_accept`/`tcp_retransmit`/`tcp_rtt`/`tcp_close`/`dns` |
| `netprobe_events_dropped_total` | Counter | `source`, `path` | 丢弃事件计数。`source` 为 `bpf_ringbuf`/`bpf_map_full`/`userspace_queue`/`decode_error`，`path` 对应各采集路径 |
| `netprobe_build_info` | Gauge | `version`, `go_version`, `kernel` | 固定值为 1 的构建与运行环境元信息 |

---

## 6. CLI 约定

二进制名称为 `netprobe`，退出码统一约定：`0` 表示成功，`1` 表示运行错误，`2` 表示参数错误或 `self-check` 检测到必需环境缺失。

### 6.1 子命令一览

#### `netprobe run`

启动 eBPF 采集器、聚合层、SQLite 存储、HTTP 服务和可选 JSONL 输出。

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-c, --config <path>` | 空 | YAML 配置文件路径；命令行参数可覆盖配置文件 |
| `--listen <addr>` | `127.0.0.1:9108` | HTTP、API 与 `/metrics` 监听地址 |
| `--db <path>` | `/var/lib/netprobe/netprobe.db` | SQLite 数据库路径；传入 `:memory:` 或空字符串时禁用落盘 |
| `--jsonl-out <path>` | 空 | 实时事件流输出路径，`-` 表示标准输出 |
| `--connections-only` | `false` | 仅采集连接生命周期，关闭 RTT 采样与 DNS |
| `--disable-dns` | `false` | 关闭 DNS 采集 |
| `--capture-dns-qname` | `false` | 采集 DNS 请求域名（默认关闭） |
| `--skip-preflight` | `false` | 跳过非致命自检警告（必需项缺失仍会失败） |

#### `netprobe top`

实时终端观测视图，每周期刷新展示系统摘要、丢弃计数、活跃/最近连接表（PID、进程、cgroup、源目标地址、状态、RTT、重传、收发字节）和最近慢 DNS。

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--api <url>` | `http://127.0.0.1:9108` | 已运行的 `netprobe run` HTTP 地址 |
| `--interval <duration>` | `1s` | 刷新周期 |
| `--sort <field>` | `bytes` | 排序字段：`bytes`、`rtt`、`retrans`、`recent` |
| `--limit <n>` | `20` | 最大展示行数 |
| `--comm <name>` | 空 | 按进程名过滤 |
| `--cgroup <substr>` | 空 | 按 cgroup 路径子串过滤 |
| `--port <n>` | `0` | 按目标端口过滤 |

#### `netprobe query`

查询历史或活跃连接记录。指定 `--db` 时直接只读打开 SQLite，未指定 `--db` 时请求 `--api`。

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--api <url>` | `http://127.0.0.1:9108` | 服务端 HTTP 地址 |
| `--db <path>` | 空 | 直接查询本地 SQLite 文件 |
| `--active` | `false` | 仅查询当前活跃连接（需通过 `--api`） |
| `--from <time\|duration>` | `15m` | 起始时间（RFC3339 或相对时长如 `15m`、`1h`） |
| `--to <time>` | 当前时间 | 结束时间（RFC3339） |
| `--pid <n>` | `0` | 按 PID 过滤 |
| `--comm <name>` | 空 | 按进程名过滤 |
| `--cgroup <substr>` | 空 | 按 cgroup 路径或 ID 过滤 |
| `--dst-port <n>` | `0` | 按目标端口过滤 |
| `--dst-addr <ip\|cidr>` | 空 | 按目标 IP 或 CIDR 过滤 |
| `--status <status>` | 空 | 按状态过滤（`active`/`closed`/`failed`） |
| `--limit <n>` | `100` | 返回条数上限 |
| `--format <fmt>` | `table` | 输出格式：`table`、`json`、`jsonl` |

#### `netprobe dns`

查询历史 DNS 记录与慢查询。

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--api <url>` | `http://127.0.0.1:9108` | 服务端 HTTP 地址 |
| `--db <path>` | 空 | 直接查询本地 SQLite 文件 |
| `--from <time\|duration>` | `15m` | 起始时间 |
| `--to <time>` | 当前时间 | 结束时间 |
| `--pid <n>` | `0` | 按 PID 过滤 |
| `--comm <name>` | 空 | 按进程名过滤 |
| `--cgroup <substr>` | 空 | 按 cgroup 路径过滤 |
| `--resolver <ip>` | 空 | 按 resolver 地址过滤 |
| `--rcode <code\|name>` | 空 | 按状态码过滤（如 `NXDOMAIN`、`SERVFAIL` 或 `3`） |
| `--min-ms <float>` | `0` | 最小耗时阈值（毫秒） |
| `--limit <n>` | `100` | 返回条数上限 |
| `--format <fmt>` | `table` | 输出格式：`table`、`json`、`jsonl` |

#### `netprobe self-check`

检查当前主机的运行前置条件并逐项输出 `PASS`、`WARN` 或 `FAIL` 及修复建议：

1. Linux 内核版本（要求 `>= 5.8` 以支持 BPF ringbuf，推荐 `>= 5.15`）。
2. BTF 文件 `/sys/kernel/btf/vmlinux` 是否存在且可读。
3. tracefs 挂载与目标 tracepoint 可用性（`sock:inet_sock_set_state`、`tcp:tcp_retransmit_skb`、`tcp:tcp_destroy_sock`、`tcp:tcp_probe`），若缺失则检查对应 kprobe 符号是否在 `/proc/kallsyms` 可用并提示将触发降级。
4. cgroup v2 挂载状态（`/sys/fs/cgroup`）。
5. 进程有效权限（`CAP_BPF` 与 `CAP_PERFMON`，或 `CAP_SYS_ADMIN` / root）。
6. 内核 BPF JIT 与 `unprivileged_bpf_disabled` 状态提示。

支持 `--json` 输出结构化检查报告。

#### `netprobe version`

输出版本号、Git Commit、Go 版本、目标架构和编译时间。

---

## 7. HTTP API、汇总页与 JSONL 约定

所有 `/api/v1/...` 接口返回 `Content-Type: application/json; charset=utf-8`（流式接口除外）。错误响应统一格式为：

```json
{
  "error": "invalid parameter: dst_port must be in 1..65535"
}
```

### 7.1 端点列表

| 方法与路径 | 说明 | 主要查询参数 |
|---|---|---|
| `GET /` | 只读 HTML 汇总页（内嵌静态模板，无外链依赖），展示运行状态、丢弃率、进程流量排行、活跃连接和慢 DNS | 无 |
| `GET /metrics` | Prometheus 指标导出 | 无 |
| `GET /healthz` | 服务健康状态、已挂载探针列表（含是否降级为 kprobe） | 无 |
| `GET /api/v1/summary` | 全局聚合摘要：运行时间、活跃连接数、累计收发字节、累计重传、RTT/DNS 分位数、进程排行和丢弃统计 | `top_n`（默认 10） |
| `GET /api/v1/connections/active` | 当前活跃连接列表 | `pid`, `comm`, `cgroup`, `dst_port`, `dst_addr`, `sort`, `limit` |
| `GET /api/v1/connections` | SQLite 历史连接查询 | `from`, `to`, `pid`, `comm`, `cgroup`, `dst_port`, `dst_addr`, `status`, `limit`, `offset` |
| `GET /api/v1/dns` | SQLite 历史 DNS 查询 | `from`, `to`, `pid`, `comm`, `cgroup`, `resolver`, `rcode`, `min_ms`, `limit`, `offset` |
| `GET /api/v1/stats/drops` | 内核态和用户态分路径丢弃计数 | 无 |
| `GET /api/v1/events/stream` | 实时 JSONL（`application/x-ndjson`）事件流 | `type`, `pid`, `comm`, `dst_port` |

### 7.2 核心响应结构示例

**连接记录（`ConnectionRecord`）**：

```json
{
  "id": "0xffff888123456780-1735574400000000000",
  "pid": 14203,
  "tid": 14203,
  "comm": "curl",
  "cgroup_id": 12456,
  "cgroup_path": "/user.slice/user-1000.slice/session-2.scope",
  "container_id": "",
  "family": "ipv4",
  "protocol": "tcp",
  "direction": "outbound",
  "src_addr": "10.0.2.15",
  "src_port": 51432,
  "dst_addr": "93.184.216.34",
  "dst_port": 443,
  "state": "ESTABLISHED",
  "status": "active",
  "errno": 0,
  "start_time": "2026-12-30T15:54:00.123456Z",
  "end_time": null,
  "duration_ms": 142.8,
  "handshake_ms": 12.4,
  "srtt_us": 11850,
  "min_rtt_us": 11200,
  "max_rtt_us": 14900,
  "rtt_samples": 4,
  "retransmits": 0,
  "bytes_tx": 1280,
  "bytes_rx": 18432
}
```

**DNS 记录（`DNSRecord`）**：

```json
{
  "timestamp": "2026-12-30T15:54:00.095120Z",
  "pid": 14203,
  "tid": 14203,
  "comm": "curl",
  "cgroup_id": 12456,
  "cgroup_path": "/user.slice/user-1000.slice/session-2.scope",
  "resolver_addr": "127.0.0.53",
  "resolver_port": 53,
  "txid": 41283,
  "rcode": "NOERROR",
  "rcode_num": 0,
  "duration_ms": 18.6,
  "qtype": "A",
  "qname": ""
}
```

### 7.3 JSONL 事件流格式

每一行为一条完整 JSON 对象，带统一字段 `ts`（RFC3339Nano）、`type`（`tcp_state`/`tcp_accept`/`tcp_retransmit`/`tcp_rtt`/`tcp_close`/`dns`）、`pid`、`comm`、`cgroup_id`、`cgroup_path` 及事件专属字段。

---

## 8. SQLite 存储与 TTL 清理

使用纯 Go 的 `modernc.org/sqlite`，初始化时启用 `PRAGMA journal_mode=WAL`、`PRAGMA synchronous=NORMAL`、`PRAGMA busy_timeout=5000`。写入端采用内存缓冲队列 + 定时/定量事务批量提交（默认每 500 ms 或满 256 条提交一次），查询端共享连接池并发读取。

### 8.1 表结构

```sql
CREATE TABLE IF NOT EXISTS connections (
    id            TEXT PRIMARY KEY,
    sock_ptr      INTEGER NOT NULL,
    pid           INTEGER NOT NULL,
    tid           INTEGER NOT NULL,
    comm          TEXT NOT NULL,
    cgroup_id     INTEGER NOT NULL,
    cgroup_path   TEXT NOT NULL,
    container_id  TEXT NOT NULL DEFAULT '',
    family        TEXT NOT NULL,
    protocol      TEXT NOT NULL,
    direction     TEXT NOT NULL,
    src_addr      TEXT NOT NULL,
    src_port      INTEGER NOT NULL,
    dst_addr      TEXT NOT NULL,
    dst_port      INTEGER NOT NULL,
    last_state    TEXT NOT NULL,
    status        TEXT NOT NULL,
    errno         INTEGER NOT NULL DEFAULT 0,
    start_time_ns INTEGER NOT NULL,
    end_time_ns   INTEGER NOT NULL,
    duration_ns   INTEGER NOT NULL,
    handshake_ns  INTEGER NOT NULL DEFAULT 0,
    srtt_us       INTEGER NOT NULL DEFAULT 0,
    min_rtt_us    INTEGER NOT NULL DEFAULT 0,
    max_rtt_us    INTEGER NOT NULL DEFAULT 0,
    rtt_samples   INTEGER NOT NULL DEFAULT 0,
    retransmits   INTEGER NOT NULL DEFAULT 0,
    bytes_tx      INTEGER NOT NULL DEFAULT 0,
    bytes_rx      INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_conn_end_time ON connections(end_time_ns);
CREATE INDEX IF NOT EXISTS idx_conn_pid ON connections(pid, end_time_ns);
CREATE INDEX IF NOT EXISTS idx_conn_comm ON connections(comm, end_time_ns);
CREATE INDEX IF NOT EXISTS idx_conn_cgroup ON connections(cgroup_path, end_time_ns);
CREATE INDEX IF NOT EXISTS idx_conn_dport ON connections(dst_port, end_time_ns);

CREATE TABLE IF NOT EXISTS dns_queries (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ns  INTEGER NOT NULL,
    pid           INTEGER NOT NULL,
    tid           INTEGER NOT NULL,
    comm          TEXT NOT NULL,
    cgroup_id     INTEGER NOT NULL,
    cgroup_path   TEXT NOT NULL,
    container_id  TEXT NOT NULL DEFAULT '',
    resolver_addr TEXT NOT NULL,
    resolver_port INTEGER NOT NULL,
    txid          INTEGER NOT NULL,
    rcode         TEXT NOT NULL,
    rcode_num     INTEGER NOT NULL,
    duration_ns   INTEGER NOT NULL,
    qtype         TEXT NOT NULL DEFAULT '',
    qname         TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_dns_time ON dns_queries(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_dns_comm ON dns_queries(comm, timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_dns_cgroup ON dns_queries(cgroup_path, timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_dns_rcode ON dns_queries(rcode_num, timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_dns_duration ON dns_queries(duration_ns);
```

### 8.2 保留与清理策略

- `storage.retention` 默认 `24h`，后台定时任务每 `storage.cleanup_interval`（默认 `5m`）删除超出 TTL 的记录。
- 同时支持 `storage.max_connections`（默认 500,000）和 `storage.max_dns_queries`（默认 500,000）硬上限，超过时删除最旧批次，避免磁盘占满。
- 服务收到 `SIGINT`/`SIGTERM` 正常退出时刷盘所有缓冲记录，并将当前活跃连接以快照状态落盘或正常结束，确保重启后历史查询连续可用。

---

## 9. YAML 配置约定

完整示例见后续 `configs/netprobe.example.yaml`，核心结构如下：

```yaml
listen_addr: "127.0.0.1:9108"
log_level: "info" # debug | info | warn | error

ebpf:
  ringbuf_bytes: 4194304         # 4 MiB，须为页大小的 2 的幂次
  max_conn_entries: 65536        # conn_meta LRU map 上限
  max_dns_inflight: 16384        # dns_inflight LRU map 上限
  rtt_probe_mode: "kprobe"       # kprobe (tcp_rcv_established) | tracepoint (tcp_probe)
  rtt_min_interval: "100ms"      # 单连接 RTT 采样最小间隔
  connections_only: false        # true 时仅采连接生命周期
  drop_poll_interval: "2s"       # 轮询 BPF drop_stats 的周期

dns:
  enabled: true
  port: 53
  capture_qname: false           # 默认只记录元数据，不记录域名

filters:
  pids: []                       # 单 PID 下推内核，多 PID 在用户态补充过滤
  cgroup_paths: []               # 支持前缀匹配；单精确 cgroup 可下推内核
  ports: []                      # 匹配源或目标端口
  cidrs: []                      # IPv4/IPv6 CIDR 前缀；单 IPv4 前缀可下推内核
  sample_rate: 1.0               # (0.0, 1.0]，1.0 为全量采集

storage:
  path: "/var/lib/netprobe/netprobe.db"
  retention: "24h"
  cleanup_interval: "5m"
  batch_size: 256
  flush_interval: "500ms"
  max_connections: 500000
  max_dns_queries: 500000

metrics:
  max_label_groups: 500

jsonl:
  output: ""                     # 文件路径或 "-"（stdout），为空则关闭
  buffer_size: 4096
```

---

## 10. 验收测试计划

每项核心能力对应至少一个可运行的测试或验收脚本：

| 验收项 | 类型 | 验证方式与通过标准 |
|---|---|---|
| 事件 ABI 与编解码 | 单元测试 | 校验 `np_tcp_event`（128 B）与 `np_dns_event`（208 B）字节布局、DNS 线格式 QNAME 解码、边界截断处理 |
| 配置与过滤 | 单元测试 | YAML 解析、非法值报错、PID/cgroup/端口/IPv4/IPv6 CIDR 过滤与采样率统计 |
| 聚合与基数保护 | 单元测试 | 连接生命周期状态机、握手/RTT/重传/字节增量计算、活跃连接过期回收、Prometheus 标签基数折叠 |
| 存储与查询 | 单元测试 | SQLite WAL 批量写入、多条件组合查询、TTL 过期清理、重启重新打开 DB 后数据可读 |
| HTTP API 与汇总页 | 单元测试 | `/healthz`、`/metrics`、`/api/v1/summary`、`/api/v1/connections`、`/api/v1/dns`、`/api/v1/stats/drops`、`/api/v1/events/stream` 和 `/` HTML 渲染 |
| 竞态与静态检查 | 自动化检查 | `go test -race ./...`、`go vet ./...` 全部通过 |
| 真实内核 BPF 集成测试 | 集成测试（root） | 使用 network namespace + `veth` 发起真实 TCP 连接、收发数据和本地模拟 UDP DNS 服务器，验证 BPF -> ringbuf -> 聚合 -> SQLite -> API 全链路 |
| Fedora 真实流量对照 | 验收脚本（root） | `curl`、`wrk`/`iperf3` 流量在 `top` 和 `query` 中显示正确进程、cgroup、地址与端口；RTT 与重传和 `ss -ti`、`nstat` 在可解释误差内 |
| 故障注入与慢 DNS | 验收脚本（root） | `tc netem` 注入延迟（如 50 ms）与丢包（如 5%）后，1 个刷新周期内观测到 RTT 上升与重传增长；慢 DNS 测试（延迟 200 ms）准确出现在 `netprobe dns`；重启服务后历史查询与指标正常 |
| 压力与开销基准 | 实测报告 | 在真实内核上使用 `wrk` / `iperf3` 压测，将 CPU 占比、内存、吞吐、事件丢失率和内核版本写入 `docs/measurements/` 并在 `README.md` 标明证据与限制 |

---

## 11. 实施里程碑（小步提交）

1. **Commit 1**：`SPEC.md`、模块初始化和项目目录约定。
2. **Commit 2**：`bpf/include/netprobe_events.h`、`bpf/netprobe.bpf.c` 与 `bpf2go` 构建脚本（在真实内核 BTF 上编译验证）。
3. **Commit 3**：`internal/config`、`internal/events`、`internal/cgroup`、`internal/preflight` 及对应单元测试。
4. **Commit 4**：`internal/bpf` 加载器（含 tracepoint -> kprobe 降级、ringbuf 批量读取和 drop 计数读取）。
5. **Commit 5**：`internal/aggregator`、`internal/storage`（SQLite WAL + TTL）和 `internal/metrics` 及完整单元测试。
6. **Commit 6**：`internal/api`（REST + `/metrics` + NDJSON 流 + 嵌入汇总页）与 `internal/tui`（`top` 视图）。
7. **Commit 7**：`cmd/netprobe` CLI 组装、配置示例、`systemd` unit、容器与 DaemonSet 示例、`Makefile`。
8. **Commit 8**：netns + `veth` 集成测试、真实内核 verifier 调通、验收脚本、`docs/measurements/` 实测数据与 `README.md`。
