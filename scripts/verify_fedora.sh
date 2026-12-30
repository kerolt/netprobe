#!/usr/bin/env bash
# Fedora 真实内核端到端验收与压测脚本。
# 请使用 root 权限执行：sudo ./scripts/verify_fedora.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: run this script with sudo: sudo ./scripts/verify_fedora.sh" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/netprobe"
KERNEL="$(uname -r)"
DATE_TAG="$(date -u +%Y%m%d-%H%M%S)"
OUT_MD="${ROOT_DIR}/docs/measurements/fedora-${KERNEL}-${DATE_TAG}.md"
TMP_DIR="$(mktemp -d /tmp/netprobe-verify.XXXXXX)"
DB_PATH="${TMP_DIR}/netprobe.db"
API="http://127.0.0.1:19108"
NS="np-acc-$$"
VHOST="npvh$$"
VPEER="npvp$$"

NP_PID=""
IPERF_PID=""
HTTP_SRV_PID=""

cleanup() {
  set +e
  [[ -n "${NP_PID}" ]] && kill "${NP_PID}" 2>/dev/null && wait "${NP_PID}" 2>/dev/null
  [[ -n "${IPERF_PID}" ]] && kill "${IPERF_PID}" 2>/dev/null
  [[ -n "${HTTP_SRV_PID}" ]] && kill "${HTTP_SRV_PID}" 2>/dev/null
  ip netns del "${NS}" 2>/dev/null || true
  ip link del "${VHOST}" 2>/dev/null || true
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

mkdir -p "${ROOT_DIR}/docs/measurements"

echo "==> 1. Preflight self-check"
"${BIN}" self-check

echo "==> 2. Real-kernel BPF integration test (race + integration)"
if [[ -x "${ROOT_DIR}/bin/integration.test" ]]; then
  "${ROOT_DIR}/bin/integration.test" -test.v
else
  GO_ENV=()
  if [[ -n "${SUDO_USER:-}" ]]; then
    USER_HOME="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
    if [[ -d "${USER_HOME}/.go/pkg/mod" ]]; then
      GO_ENV+=("GOMODCACHE=${USER_HOME}/.go/pkg/mod" "GOPATH=${USER_HOME}/.go")
    elif [[ -d "${USER_HOME}/go/pkg/mod" ]]; then
      GO_ENV+=("GOMODCACHE=${USER_HOME}/go/pkg/mod" "GOPATH=${USER_HOME}/go")
    fi
    if [[ -d "${USER_HOME}/.cache/go-build" ]]; then
      GO_ENV+=("GOCACHE=${USER_HOME}/.cache/go-build")
    fi
  fi
  (cd "${ROOT_DIR}" && env "${GO_ENV[@]}" go test -race -v -tags=integration ./test/integration/...)
fi

echo "==> 3. Start netprobe daemon on ${API}"
"${BIN}" run --listen 127.0.0.1:19108 --db "${DB_PATH}" --capture-dns-qname >"${TMP_DIR}/netprobe.log" 2>&1 &
NP_PID=$!
sleep 1.5
curl -sf "${API}/healthz" | head -c 400; echo

echo "==> 4. Setup netns + veth pair for netem delay/loss & ss/nstat comparison"
ip netns add "${NS}"
ip link add "${VHOST}" type veth peer name "${VPEER}"
ip link set "${VPEER}" netns "${NS}"
ip addr add 198.18.77.1/30 dev "${VHOST}"
ip link set "${VHOST}" up
ip netns exec "${NS}" ip addr add 198.18.77.2/30 dev "${VPEER}"
ip netns exec "${NS}" ip link set "${VPEER}" up
ip netns exec "${NS}" ip link set lo up

# 在对端 netns 内启动本地 HTTP 与 iperf3 服务端
ip netns exec "${NS}" python3 -m http.server 18080 --bind 198.18.77.2 >/dev/null 2>&1 &
HTTP_SRV_PID=$!
if command -v iperf3 >/dev/null 2>&1; then
  ip netns exec "${NS}" iperf3 -s -B 198.18.77.2 -p 15201 >/dev/null 2>&1 &
  IPERF_PID=$!
fi
sleep 1

echo "==> 5. Baseline curl + wrk traffic"
curl -sf "http://198.18.77.2:18080/" >/dev/null
if command -v wrk >/dev/null 2>&1; then
  wrk -t2 -c16 -d5s "http://198.18.77.2:18080/" | tee "${TMP_DIR}/wrk_baseline.txt"
fi
"${BIN}" query --api "${API}" --dst-port 18080 --limit 5

NETEM_RESULT="skipped (tc not installed; install iproute-tc to run netem validation)"
if command -v tc >/dev/null 2>&1; then
  echo "==> 6. Inject tc netem delay 50ms + loss 5%"
  tc qdisc add dev "${VHOST}" root netem delay 50ms loss 5%
  NSTAT_BEFORE="$(nstat -az TcpRetransSegs | awk '/TcpRetransSegs/{print $2}')"
  if command -v iperf3 >/dev/null 2>&1; then
    iperf3 -c 198.18.77.2 -p 15201 -t 5 >/dev/null 2>&1 || true
  else
    for _ in $(seq 1 10); do curl -sf "http://198.18.77.2:18080/" >/dev/null || true; done
  fi
  NSTAT_AFTER="$(nstat -az TcpRetransSegs | awk '/TcpRetransSegs/{print $2}')"
  sleep 1
  NETEM_JSON="$(curl -sf "${API}/api/v1/connections?dst_port=15201&limit=5")"
  NETEM_RESULT="nstat TcpRetransSegs delta=$((NSTAT_AFTER - NSTAT_BEFORE)); netprobe sample=${NETEM_JSON}"
  tc qdisc del dev "${VHOST}" root
else
  echo "WARN: tc not installed; skipping netem delay/loss injection"
fi

echo "==> 7. Benchmark CPU, RSS, and event drop rate under load"
read_cpu_ticks() {
  awk '{print $14 + $15}' "/proc/$1/stat"
}
CLK_TCK="$(getconf CLK_TCK)"
T0="$(date +%s%N)"
CPU0="$(read_cpu_ticks "${NP_PID}")"

BENCH_TOOL="curl-loop"
BENCH_SUMMARY=""
if command -v wrk >/dev/null 2>&1; then
  BENCH_TOOL="wrk -t4 -c64 -d10s"
  BENCH_SUMMARY="$(wrk -t4 -c64 -d10s "http://198.18.77.2:18080/" | tr '\n' ' ')"
elif command -v iperf3 >/dev/null 2>&1; then
  BENCH_TOOL="iperf3 -t 10 -P 4"
  BENCH_SUMMARY="$(iperf3 -c 198.18.77.2 -p 15201 -t 10 -P 4 | tail -n 5 | tr '\n' ' ')"
else
  for _ in $(seq 1 200); do curl -sf "http://198.18.77.2:18080/" >/dev/null; done
fi

sleep 1
T1="$(date +%s%N)"
CPU1="$(read_cpu_ticks "${NP_PID}")"
RSS_KB="$(awk '/VmRSS:/{print $2}' "/proc/${NP_PID}/status")"
ELAPSED_S="$(awk -v t0="${T0}" -v t1="${T1}" 'BEGIN{printf "%.3f", (t1-t0)/1e9}')"
CPU_PCT="$(awk -v c0="${CPU0}" -v c1="${CPU1}" -v hz="${CLK_TCK}" -v dt="${ELAPSED_S}" 'BEGIN{printf "%.2f", ((c1-c0)/hz)/dt*100}')"
SUMMARY_JSON="$(curl -sf "${API}/api/v1/summary")"
DROPS_JSON="$(curl -sf "${API}/api/v1/stats/drops")"

echo "==> 8. Restart netprobe and confirm history continuity"
kill "${NP_PID}"
wait "${NP_PID}" || true
NP_PID=""

"${BIN}" run --listen 127.0.0.1:19108 --db "${DB_PATH}" >>"${TMP_DIR}/netprobe.log" 2>&1 &
NP_PID=$!
sleep 1.5
RESTART_COUNT="$(curl -sf "${API}/api/v1/connections?limit=5" | python3 -c 'import sys,json; print(json.load(sys.stdin)["count"])')"
echo "Connections queryable after restart: ${RESTART_COUNT}"

cat >"${OUT_MD}" <<EOF
# Fedora 实测记录（${DATE_TAG}）

- 主机内核：\`${KERNEL}\`
- 发行版：\`$(grep PRETTY_NAME /etc/os-release | cut -d= -f2- | tr -d '"')\`
- 压测命令：\`${BENCH_TOOL}\`
- 压测窗口：${ELAPSED_S} s
- netprobe CPU 占用：${CPU_PCT}%（单核百分比）
- netprobe 驻留内存（VmRSS）：${RSS_KB} KiB
- 重启后历史可查询条数：${RESTART_COUNT}

## 压测工具输出摘要

\`\`\`text
${BENCH_SUMMARY}
\`\`\`

## tc netem 故障注入结果

\`\`\`text
${NETEM_RESULT}
\`\`\`

## /api/v1/summary 快照

\`\`\`json
${SUMMARY_JSON}
\`\`\`

## /api/v1/stats/drops 快照

\`\`\`json
${DROPS_JSON}
\`\`\`
EOF

echo "==> Measurement report written to ${OUT_MD}"
