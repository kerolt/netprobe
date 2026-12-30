# netprobe

`netprobe` 是面向单台 Linux 主机或 Kubernetes 节点的网络观测探针。它用 eBPF CO-RE 在内核采集 TCP 与 UDP DNS 事件，用 Go 在用户态聚合、存储和查询，最终交付单个无 CGO 依赖的可执行文件。

## 解决的问题

- 定位哪个进程或 cgroup 在什么时间向哪个地址和端口发起或接受了连接，以及是否失败。
- 观测 TCP 建连握手耗时、RTT 样本分布与重传次数。
- 排查慢 DNS 查询、错误 `rcode`（如 `NXDOMAIN`、`SERVFAIL`）和使用的 resolver。
- 按进程或容器统计 TCP 收发字节数，提供实时终端视图、Prometheus 指标、HTTP/JSON 接口、只读汇总页和最近历史查询。

## 架构概览

完整规格、事件 ABI、指标口径与 API 约定见 [SPEC.md](SPEC.md)。

```mermaid
flowchart LR
    subgraph Kernel["Linux 内核（eBPF CO-RE）"]
        TP["TCP Tracepoints / Kprobes<br/>inet_sock_set_state / inet_csk_accept<br/>tcp_retransmit_skb / tcp_rcv_established / tcp_destroy_sock"]
        DNS["UDP DNS Kprobes<br/>udp_sendmsg / udpv6_sendmsg / skb_consume_udp"]
        MAPS[("Maps: conn_meta / dns_inflight<br/>filter_cfg / drop_stats")]
        RB[("RingBuf: events")]
        TP & DNS --> MAPS
        TP & DNS --> RB
    end

    subgraph Userspace["netprobe 单一二进制（Go）"]
        COL["Collector + Cgroup Resolver"]
        AGG["Aggregator<br/>活跃连接表 / 进程统计 / 采样与基数保护"]
        PROM["Prometheus /metrics"]
        DB["SQLite WAL 历史存储（带 TTL）"]
        API["HTTP /api/v1/... + 汇总页 + NDJSON"]
        CLI["CLI: run / top / query / dns / self-check"]
        RB --> COL --> AGG
        AGG --> PROM & DB & API
        DB --> API
        API -.-> CLI
        DB -.直连只读查询.-> CLI
    end
```

## 构建与运行

### 1. 构建二进制

当前仓库已包含 `bpf2go` 生成的 CO-RE 目标文件，直接构建即可得到无 CGO 单一二进制：

```bash
make build
```

修改 `bpf/netprobe.bpf.c` 或 `bpf/include/netprobe_events.h` 后，重新从本机 BTF 生成 `vmlinux.h` 并编译 eBPF：

```bash
make generate
make build
```

### 2. 环境自检

启动前检查内核版本（要求 `>= 5.8`）、BTF、tracepoint/kprobe、cgroup v2 和进程 capabilities：

```bash
sudo ./bin/netprobe self-check
```

### 3. 启动探针

```bash
sudo ./bin/netprobe run --config configs/netprobe.example.yaml
```

常用开关：

- `--listen 127.0.0.1:9108`：HTTP API、`/metrics` 与只读汇总页监听地址。
- `--db /var/lib/netprobe/netprobe.db`：SQLite 历史库路径，传 `:memory:` 可关闭落盘。
- `--disable-dns`：关闭 UDP DNS 采集。
- `--connections-only`：仅采集 TCP 连接生命周期，关闭 RTT 采样、重传和 DNS。
- `--capture-dns-qname`：开启 DNS 域名采集（默认关闭，仅记录元数据）。
- `--jsonl-out /var/log/netprobe-events.jsonl`（或 `-` 输出到标准输出）：实时输出 JSONL 事件流。

### 4. 实时观测与查询

```bash
# 实时终端视图
./bin/netprobe top --api http://127.0.0.1:9108 --sort bytes

# 查询最近 15 分钟的目标 443 端口历史连接
./bin/netprobe query --from 15m --dst-port 443 --comm curl

# 直接只读查询本地 SQLite（服务停止后仍可用）
./bin/netprobe query --db /var/lib/netprobe/netprobe.db --from 1h --format jsonl

# 查询耗时超过 100 ms 的慢 DNS 或 NXDOMAIN
./bin/netprobe dns --from 30m --min-ms 100
./bin/netprobe dns --from 30m --rcode NXDOMAIN
```

浏览器访问 `http://127.0.0.1:9108/` 可打开内嵌只读汇总页；Prometheus 抓取 `http://127.0.0.1:9108/metrics`。

## 固定 Prometheus 指标

| 指标名 | 类型 | 标签 |
|---|---|---|
| `netprobe_tcp_connections_total` | Counter | `direction`, `status`, `comm`, `cgroup` |
| `netprobe_tcp_active_connections` | Gauge | `direction`, `comm`, `cgroup` |
| `netprobe_tcp_handshake_duration_seconds` | Histogram | `direction`, `comm`, `cgroup` |
| `netprobe_tcp_rtt_seconds` | Histogram | `comm`, `cgroup` |
| `netprobe_tcp_retransmits_total` | Counter | `comm`, `cgroup` |
| `netprobe_tcp_bytes_total` | Counter | `direction`, `comm`, `cgroup` |
| `netprobe_dns_queries_total` | Counter | `rcode`, `resolver`, `comm`, `cgroup` |
| `netprobe_dns_query_duration_seconds` | Histogram | `rcode`, `resolver`, `comm`, `cgroup` |
| `netprobe_events_total` | Counter | `type` |
| `netprobe_events_dropped_total` | Counter | `source`, `path` |
| `netprobe_build_info` | Gauge | `version`, `go_version`, `kernel` |

为防止高基数消耗内存，超过 `metrics.max_label_groups`（默认 500）的新 `(comm, cgroup)` 组合自动折叠为 `_other`。

## 部署方式

- **systemd**：参考 [deploy/systemd/netprobe.service](deploy/systemd/netprobe.service)，仅授予 `CAP_BPF`、`CAP_PERFMON` 和 `CAP_DAC_READ_SEARCH`。
- **容器与 Kubernetes DaemonSet**：参考 [deploy/docker/Dockerfile](deploy/docker/Dockerfile) 和 [deploy/k8s/daemonset.yaml](deploy/k8s/daemonset.yaml)。
- **配置模板**：参考 [configs/netprobe.example.yaml](configs/netprobe.example.yaml)。

## 测试、真实内核验证与实测证据

### 自动化单测与竞态检查

```bash
make vet
make test
```

本机（Fedora Linux 45，内核 `7.3.11-300.fc45.x86_64`，Go `1.27.5`，Clang `23.1.6`）已完成：

- `bpf/netprobe.bpf.c` 使用本机 `/sys/kernel/btf/vmlinux` 经 `clang -O2 -g -Wall -Werror` 编译并通过 `bpf2go` 生成绑定与 `_Static_assert` ABI 校验。
- 全部 11 个 Go 包通过 `go vet ./...` 与 `go test -race -count=1 ./...`。
- `CGO_ENABLED=0` 静态构建单一二进制 `bin/netprobe` 成功。

### 真实内核加载、故障注入与压测基准

由于 BPF 加载、verifier 校验、`ip netns`/`veth` 集成测试和 `tc netem` 需要特权权限，请在目标 Fedora 主机上使用 root 执行一键验收与实测脚本：

```bash
# 如需执行 tc netem 延迟与丢包注入对照，先安装 iproute-tc
sudo dnf install -y iproute-tc

sudo ./scripts/verify_fedora.sh
```

脚本会依次执行 `self-check`、`go test -race -tags=integration ./test/integration/...`、真实流量（`curl`/`wrk`/`iperf3`）、`tc netem` + `nstat` 对照、服务重启历史连续性验证，以及压测期间的 CPU、VmRSS 和丢弃率实测，并将结果写入 `docs/measurements/`。

在完成真实内核运行并提交 `docs/measurements/` 报告前，本文档不填写估算的性能数字。

## 已知限制与范围边界

- **平台支持**：仅支持启用 BTF 且内核版本 `>= 5.8` 的 Linux（当前 `bpf2go` 默认目标为 `amd64`）；不支持 Windows 和 macOS。
- **进程归属边界**：在 `netprobe` 启动之前就已经建立的 TCP 长连接没有经过 `SYN_SENT` 或 `accept`，其历史事件可能缺少 `pid`/`comm`/`cgroup`（记为 `pid=0` / `unknown`）。
- **DNS 范围**：仅观测明文 UDP DNS（默认 53 端口，可配置）；不解析 TCP DNS、DoT 或 DoH，默认不采集域名内容。
- **非目标能力**：不做 L7/TLS 载荷解析、不做全量 pcap 抓包、不做多节点集群聚合，也不提供 HTTP 用户鉴权（默认仅监听 `127.0.0.1:9108`）。
