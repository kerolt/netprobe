package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/kerolt/netprobe/internal/api"
	"github.com/kerolt/netprobe/internal/storage"
	"github.com/kerolt/netprobe/internal/tui"
)

const defaultAPIURL = "http://127.0.0.1:9108"

func cmdTop(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("top", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var opts tui.TopOptions
	var port uint
	fs.StringVar(&opts.APIURL, "api", defaultAPIURL, "Running netprobe HTTP API URL")
	fs.DurationVar(&opts.Interval, "interval", time.Second, "Refresh interval")
	fs.StringVar(&opts.SortBy, "sort", "bytes", "Sort active connections by: bytes|rtt|retrans|recent")
	fs.IntVar(&opts.Limit, "limit", 20, "Maximum active connections to display")
	fs.StringVar(&opts.Comm, "comm", "", "Filter by process comm")
	fs.StringVar(&opts.Cgroup, "cgroup", "", "Filter by cgroup substring")
	fs.UintVar(&port, "port", 0, "Filter by destination port")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if port > 65535 {
		fmt.Fprintln(stderr, "invalid --port: must be 0..65535")
		return 2
	}
	opts.Port = uint16(port)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := tui.RunTop(ctx, stdout, opts); err != nil {
		fmt.Fprintf(stderr, "top error: %v\n", err)
		return 1
	}
	return 0
}

func cmdQuery(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var apiURL, dbPath, fromStr, toStr, comm, cgroupSub, dstAddr, status, format string
	var active bool
	var pid, dstPort uint
	var limit int

	fs.StringVar(&apiURL, "api", defaultAPIURL, "Running netprobe HTTP API URL")
	fs.StringVar(&dbPath, "db", "", "Query local SQLite DB directly (read-only)")
	fs.BoolVar(&active, "active", false, "Query active connections (requires --api)")
	fs.StringVar(&fromStr, "from", "15m", "Start time (RFC3339 or relative duration like 15m, 1h)")
	fs.StringVar(&toStr, "to", "", "End time (RFC3339)")
	fs.UintVar(&pid, "pid", 0, "Filter by PID")
	fs.StringVar(&comm, "comm", "", "Filter by process comm")
	fs.StringVar(&cgroupSub, "cgroup", "", "Filter by cgroup path substring")
	fs.UintVar(&dstPort, "dst-port", 0, "Filter by destination port")
	fs.StringVar(&dstAddr, "dst-addr", "", "Filter by destination IP or CIDR")
	fs.StringVar(&status, "status", "", "Filter by status (active|closed|failed)")
	fs.IntVar(&limit, "limit", 100, "Maximum rows to return")
	fs.StringVar(&format, "format", "table", "Output format: table|json|jsonl")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if dstPort > 65535 {
		fmt.Fprintln(stderr, "invalid --dst-port")
		return 2
	}

	var conns []storage.ConnectionRecord
	var err error
	if dbPath != "" {
		if active {
			fmt.Fprintln(stderr, "--active requires --api (cannot use with --db)")
			return 2
		}
		conns, err = queryConnsFromDB(dbPath, fromStr, toStr, uint32(pid), comm, cgroupSub, uint16(dstPort), dstAddr, status, limit)
	} else {
		conns, err = queryConnsFromAPI(apiURL, active, fromStr, toStr, uint32(pid), comm, cgroupSub, uint16(dstPort), dstAddr, status, limit)
	}
	if err != nil {
		fmt.Fprintf(stderr, "query failed: %v\n", err)
		return 1
	}

	if err := renderConnections(stdout, conns, format); err != nil {
		fmt.Fprintf(stderr, "render error: %v\n", err)
		return 2
	}
	return 0
}

func cmdDNS(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dns", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var apiURL, dbPath, fromStr, toStr, comm, cgroupSub, resolver, rcode, format string
	var pid uint
	var minMs float64
	var limit int

	fs.StringVar(&apiURL, "api", defaultAPIURL, "Running netprobe HTTP API URL")
	fs.StringVar(&dbPath, "db", "", "Query local SQLite DB directly (read-only)")
	fs.StringVar(&fromStr, "from", "15m", "Start time (RFC3339 or relative duration)")
	fs.StringVar(&toStr, "to", "", "End time (RFC3339)")
	fs.UintVar(&pid, "pid", 0, "Filter by PID")
	fs.StringVar(&comm, "comm", "", "Filter by process comm")
	fs.StringVar(&cgroupSub, "cgroup", "", "Filter by cgroup path substring")
	fs.StringVar(&resolver, "resolver", "", "Filter by resolver IP")
	fs.StringVar(&rcode, "rcode", "", "Filter by DNS rcode (e.g. NOERROR, NXDOMAIN, 3)")
	fs.Float64Var(&minMs, "min-ms", 0, "Minimum latency in milliseconds")
	fs.IntVar(&limit, "limit", 100, "Maximum rows to return")
	fs.StringVar(&format, "format", "table", "Output format: table|json|jsonl")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	var recs []storage.DNSRecord
	var err error
	if dbPath != "" {
		recs, err = queryDNSFromDB(dbPath, fromStr, toStr, uint32(pid), comm, cgroupSub, resolver, rcode, minMs, limit)
	} else {
		recs, err = queryDNSFromAPI(apiURL, fromStr, toStr, uint32(pid), comm, cgroupSub, resolver, rcode, minMs, limit)
	}
	if err != nil {
		fmt.Fprintf(stderr, "dns query failed: %v\n", err)
		return 1
	}

	if err := renderDNS(stdout, recs, format); err != nil {
		fmt.Fprintf(stderr, "render error: %v\n", err)
		return 2
	}
	return 0
}

func queryConnsFromDB(dbPath, fromStr, toStr string, pid uint32, comm, cg string, dstPort uint16, dstAddr, status string, limit int) ([]storage.ConnectionRecord, error) {
	store, err := storage.OpenReadOnly(dbPath)
	if err != nil {
		return nil, err
	}
	defer store.Close()

	now := time.Now().UTC()
	from, err := api.ParseTimeOrDuration(fromStr, now)
	if err != nil {
		return nil, err
	}
	to, err := api.ParseTimeOrDuration(toStr, now)
	if err != nil {
		return nil, err
	}
	return store.QueryConnections(context.Background(), storage.ConnQuery{
		From:    from,
		To:      to,
		PID:     pid,
		Comm:    comm,
		Cgroup:  cg,
		DstPort: dstPort,
		DstAddr: dstAddr,
		Status:  status,
		Limit:   limit,
	})
}

func queryConnsFromAPI(apiURL string, active bool, fromStr, toStr string, pid uint32, comm, cg string, dstPort uint16, dstAddr, status string, limit int) ([]storage.ConnectionRecord, error) {
	q := url.Values{}
	if !active && fromStr != "" {
		q.Set("from", fromStr)
	}
	if !active && toStr != "" {
		q.Set("to", toStr)
	}
	if pid > 0 {
		q.Set("pid", fmt.Sprintf("%d", pid))
	}
	if comm != "" {
		q.Set("comm", comm)
	}
	if cg != "" {
		q.Set("cgroup", cg)
	}
	if dstPort > 0 {
		q.Set("dst_port", fmt.Sprintf("%d", dstPort))
	}
	if dstAddr != "" {
		q.Set("dst_addr", dstAddr)
	}
	if !active && status != "" {
		q.Set("status", status)
	}
	q.Set("limit", fmt.Sprintf("%d", limit))

	endpoint := "/api/v1/connections"
	if active {
		endpoint = "/api/v1/connections/active"
	}
	u := strings.TrimRight(apiURL, "/") + endpoint + "?" + q.Encode()
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		Connections []storage.ConnectionRecord `json:"connections"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.Connections, nil
}

func queryDNSFromDB(dbPath, fromStr, toStr string, pid uint32, comm, cg, resolver, rcode string, minMs float64, limit int) ([]storage.DNSRecord, error) {
	store, err := storage.OpenReadOnly(dbPath)
	if err != nil {
		return nil, err
	}
	defer store.Close()

	now := time.Now().UTC()
	from, err := api.ParseTimeOrDuration(fromStr, now)
	if err != nil {
		return nil, err
	}
	to, err := api.ParseTimeOrDuration(toStr, now)
	if err != nil {
		return nil, err
	}
	return store.QueryDNS(context.Background(), storage.DNSQuery{
		From:          from,
		To:            to,
		PID:           pid,
		Comm:          comm,
		Cgroup:        cg,
		Resolver:      resolver,
		RCode:         rcode,
		MinDurationMs: minMs,
		Limit:         limit,
	})
}

func queryDNSFromAPI(apiURL, fromStr, toStr string, pid uint32, comm, cg, resolver, rcode string, minMs float64, limit int) ([]storage.DNSRecord, error) {
	q := url.Values{}
	if fromStr != "" {
		q.Set("from", fromStr)
	}
	if toStr != "" {
		q.Set("to", toStr)
	}
	if pid > 0 {
		q.Set("pid", fmt.Sprintf("%d", pid))
	}
	if comm != "" {
		q.Set("comm", comm)
	}
	if cg != "" {
		q.Set("cgroup", cg)
	}
	if resolver != "" {
		q.Set("resolver", resolver)
	}
	if rcode != "" {
		q.Set("rcode", rcode)
	}
	if minMs > 0 {
		q.Set("min_ms", fmt.Sprintf("%.3f", minMs))
	}
	q.Set("limit", fmt.Sprintf("%d", limit))

	u := strings.TrimRight(apiURL, "/") + "/api/v1/dns?" + q.Encode()
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		DNS []storage.DNSRecord `json:"dns"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.DNS, nil
}

func renderConnections(w io.Writer, conns []storage.ConnectionRecord, format string) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(conns)
	case "jsonl":
		enc := json.NewEncoder(w)
		for _, c := range conns {
			if err := enc.Encode(c); err != nil {
				return err
			}
		}
		return nil
	case "table":
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "START\tPID\tCOMM\tDIR\tSRC\tDST\tSTATUS\tDUR(ms)\tHS(ms)\tRTT(ms)\tRETR\tTX\tRX\tCGROUP")
		for _, c := range conns {
			fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s:%d\t%s:%d\t%s\t%.1f\t%.2f\t%.2f\t%d\t%s\t%s\t%s\n",
				c.StartTime.Format("15:04:05"), c.PID, c.Comm, c.Direction,
				c.SrcAddr, c.SrcPort, c.DstAddr, c.DstPort, c.Status,
				c.DurationMs, c.HandshakeMs, float64(c.SRTTUs)/1000.0, c.Retransmits,
				tui.FormatBytes(c.BytesTX), tui.FormatBytes(c.BytesRX), c.CgroupPath)
		}
		return tw.Flush()
	default:
		return fmt.Errorf("unknown format %q (want table|json|jsonl)", format)
	}
}

func renderDNS(w io.Writer, recs []storage.DNSRecord, format string) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(recs)
	case "jsonl":
		enc := json.NewEncoder(w)
		for _, r := range recs {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	case "table":
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "TIME\tPID\tCOMM\tRESOLVER\tTXID\tRCODE\tDUR(ms)\tQTYPE\tQNAME\tCGROUP")
		for _, r := range recs {
			qname := r.QName
			if qname == "" {
				qname = "-"
			}
			qtype := r.QType
			if qtype == "" {
				qtype = "-"
			}
			fmt.Fprintf(tw, "%s\t%d\t%s\t%s:%d\t%d\t%s\t%.2f\t%s\t%s\t%s\n",
				r.Timestamp.Format("15:04:05.000"), r.PID, r.Comm,
				r.ResolverAddr, r.ResolverPort, r.TxID, r.RCode, r.DurationMs, qtype, qname, r.CgroupPath)
		}
		return tw.Flush()
	default:
		return fmt.Errorf("unknown format %q (want table|json|jsonl)", format)
	}
}
