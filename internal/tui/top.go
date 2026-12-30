package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kerolt/netprobe/internal/aggregator"
	"github.com/kerolt/netprobe/internal/storage"
)

// TopOptions 配置 netprobe top 终端视图参数。
type TopOptions struct {
	APIURL   string
	Interval time.Duration
	SortBy   string
	Limit    int
	Comm     string
	Cgroup   string
	Port     uint16
}

type activeResp struct {
	Connections []storage.ConnectionRecord `json:"connections"`
}

// RunTop 周期轮询 netprobe HTTP API 并刷新终端视图，直至 ctx 取消。
func RunTop(ctx context.Context, out io.Writer, opts TopOptions) error {
	if opts.Interval <= 0 {
		opts.Interval = time.Second
	}
	if opts.Limit <= 0 {
		opts.Limit = 20
	}
	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := strings.TrimRight(opts.APIURL, "/")

	renderOnce := func() {
		sum, err1 := fetchSummary(ctx, client, baseURL)
		conns, err2 := fetchActive(ctx, client, baseURL, opts)

		// 清屏并将光标移回左上角。
		fmt.Fprint(out, "\033[H\033[2J")
		if err1 != nil || err2 != nil {
			fmt.Fprintf(out, "netprobe top — connecting to %s\n\n", baseURL)
			if err1 != nil {
				fmt.Fprintf(out, "  summary error: %v\n", err1)
			}
			if err2 != nil {
				fmt.Fprintf(out, "  active error:  %v\n", err2)
			}
			fmt.Fprintln(out, "\nPress Ctrl-C to exit.")
			return
		}
		fmt.Fprint(out, RenderFrame(sum, conns, opts))
	}

	renderOnce()
	ticker := time.NewTicker(opts.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			renderOnce()
		}
	}
}

func fetchSummary(ctx context.Context, client *http.Client, baseURL string) (aggregator.SummarySnapshot, error) {
	var sum aggregator.SummarySnapshot
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/summary?top_n=8", nil)
	if err != nil {
		return sum, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return sum, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return sum, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(resp.Body).Decode(&sum)
	return sum, err
}

func fetchActive(ctx context.Context, client *http.Client, baseURL string, opts TopOptions) ([]storage.ConnectionRecord, error) {
	q := url.Values{}
	q.Set("sort", opts.SortBy)
	q.Set("limit", fmt.Sprintf("%d", opts.Limit))
	if opts.Comm != "" {
		q.Set("comm", opts.Comm)
	}
	if opts.Cgroup != "" {
		q.Set("cgroup", opts.Cgroup)
	}
	if opts.Port > 0 {
		q.Set("dst_port", fmt.Sprintf("%d", opts.Port))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/connections/active?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var ar activeResp
	if err := json.NewDecoder(resp.Body).Decode(&ar); err != nil {
		return nil, err
	}
	return ar.Connections, nil
}

// RenderFrame 渲染一帧 netprobe top 终端输出文本。
func RenderFrame(sum aggregator.SummarySnapshot, active []storage.ConnectionRecord, opts TopOptions) string {
	var b strings.Builder

	fmt.Fprintf(&b, "netprobe top | %s | uptime %ds | sort=%s | refresh=%s\n",
		time.Now().Format("15:04:05"), int(sum.UptimeSeconds), opts.SortBy, opts.Interval)
	fmt.Fprintf(&b, "TCP: active=%d total=%d failed=%d retrans=%d tx=%s rx=%s | RTT p50=%.2fms p99=%.2fms\n",
		sum.ActiveConns, sum.TotalConns, sum.FailedConns, sum.TotalRetrans,
		FormatBytes(sum.TotalBytesTX), FormatBytes(sum.TotalBytesRX),
		sum.RTT.P50Ms, sum.RTT.P99Ms)
	fmt.Fprintf(&b, "DNS: queries=%d p50=%.2fms p99=%.2fms | Events: ok=%d dropped=%d\n\n",
		sum.TotalDNS, sum.DNSLatency.P50Ms, sum.DNSLatency.P99Ms,
		sum.TotalEvents, sum.Drops.TotalDropped)

	b.WriteString("ACTIVE CONNECTIONS\n")
	fmt.Fprintf(&b, "%-7s %-14s %-4s %-21s %-21s %-11s %8s %6s %9s %9s %s\n",
		"PID", "COMM", "DIR", "SRC", "DST", "STATE", "RTT(ms)", "RETR", "TX", "RX", "CGROUP")
	if len(active) == 0 {
		b.WriteString("  (no active connections)\n")
	} else {
		for _, c := range active {
			dir := "UNK"
			if c.Direction == "outbound" {
				dir = "OUT"
			} else if c.Direction == "inbound" {
				dir = "IN"
			}
			src := truncate(fmt.Sprintf("%s:%d", c.SrcAddr, c.SrcPort), 21)
			dst := truncate(fmt.Sprintf("%s:%d", c.DstAddr, c.DstPort), 21)
			fmt.Fprintf(&b, "%-7d %-14s %-4s %-21s %-21s %-11s %8.2f %6d %9s %9s %s\n",
				c.PID, truncate(c.Comm, 14), dir, src, dst, truncate(c.State, 11),
				float64(c.SRTTUs)/1000.0, c.Retransmits,
				FormatBytes(c.BytesTX), FormatBytes(c.BytesRX), truncate(c.CgroupPath, 32))
		}
	}

	b.WriteString("\nTOP PROCESSES / CGROUPS\n")
	fmt.Fprintf(&b, "%-14s %-32s %6s %7s %6s %9s %9s %6s\n",
		"COMM", "CGROUP", "ACTIVE", "CONNS", "RETR", "TX", "RX", "DNS")
	for i, p := range sum.TopProcesses {
		if i >= 6 {
			break
		}
		fmt.Fprintf(&b, "%-14s %-32s %6d %7d %6d %9s %9s %6d\n",
			truncate(p.Comm, 14), truncate(p.CgroupPath, 32),
			p.ActiveConns, p.TotalConns, p.Retransmits,
			FormatBytes(p.BytesTX), FormatBytes(p.BytesRX), p.DNSQueries)
	}

	if len(sum.RecentDNS) > 0 {
		b.WriteString("\nRECENT DNS\n")
		fmt.Fprintf(&b, "%-12s %-7s %-14s %-18s %-9s %9s %s\n",
			"TIME", "PID", "COMM", "RESOLVER", "RCODE", "LAT(ms)", "QNAME")
		for i, d := range sum.RecentDNS {
			if i >= 5 {
				break
			}
			qn := d.QName
			if qn == "" {
				qn = "-"
			}
			fmt.Fprintf(&b, "%-12s %-7d %-14s %-18s %-9s %9.2f %s\n",
				d.Timestamp.Format("15:04:05.000"), d.PID, truncate(d.Comm, 14),
				truncate(fmt.Sprintf("%s:%d", d.ResolverAddr, d.ResolverPort), 18),
				truncate(d.RCode, 9), d.DurationMs, truncate(qn, 36))
		}
	}

	b.WriteString("\nCtrl-C to exit\n")
	return b.String()
}

func FormatBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(n)/float64(div), "KMGT"[exp])
}

func truncate(s string, max int) string {
	if len(s) <= max || max <= 1 {
		return s
	}
	return s[:max-1] + "~"
}
