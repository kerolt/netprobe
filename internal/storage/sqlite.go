package storage

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"github.com/kerolt/netprobe/internal/config"
)

const schemaSQL = `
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
`

// ConnectionRecord 表示一条活跃或历史 TCP 连接记录。
type ConnectionRecord struct {
	ID          string     `json:"id"`
	SockPtr     uint64     `json:"-"`
	PID         uint32     `json:"pid"`
	TID         uint32     `json:"tid"`
	Comm        string     `json:"comm"`
	CgroupID    uint64     `json:"cgroup_id"`
	CgroupPath  string     `json:"cgroup_path"`
	ContainerID string     `json:"container_id,omitempty"`
	Family      string     `json:"family"`
	Protocol    string     `json:"protocol"`
	Direction   string     `json:"direction"`
	SrcAddr     string     `json:"src_addr"`
	SrcPort     uint16     `json:"src_port"`
	DstAddr     string     `json:"dst_addr"`
	DstPort     uint16     `json:"dst_port"`
	State       string     `json:"state"`
	Status      string     `json:"status"`
	Errno       int32      `json:"errno"`
	StartTime   time.Time  `json:"start_time"`
	EndTime     *time.Time `json:"end_time,omitempty"`
	DurationMs  float64    `json:"duration_ms"`
	HandshakeMs float64    `json:"handshake_ms"`
	SRTTUs      uint32     `json:"srtt_us"`
	MinRTTUs    uint32     `json:"min_rtt_us"`
	MaxRTTUs    uint32     `json:"max_rtt_us"`
	RTTSamples  uint32     `json:"rtt_samples"`
	Retransmits uint32     `json:"retransmits"`
	BytesTX     uint64     `json:"bytes_tx"`
	BytesRX     uint64     `json:"bytes_rx"`

	DurationNs  int64 `json:"-"`
	HandshakeNs int64 `json:"-"`
}

// DNSRecord 表示一条历史 UDP DNS 查询/响应记录。
type DNSRecord struct {
	Timestamp    time.Time `json:"timestamp"`
	PID          uint32    `json:"pid"`
	TID          uint32    `json:"tid"`
	Comm         string    `json:"comm"`
	CgroupID     uint64    `json:"cgroup_id"`
	CgroupPath   string    `json:"cgroup_path"`
	ContainerID  string    `json:"container_id,omitempty"`
	ResolverAddr string    `json:"resolver_addr"`
	ResolverPort uint16    `json:"resolver_port"`
	TxID         uint16    `json:"txid"`
	RCode        string    `json:"rcode"`
	RCodeNum     uint8     `json:"rcode_num"`
	DurationMs   float64   `json:"duration_ms"`
	DurationNs   int64     `json:"-"`
	QType        string    `json:"qtype,omitempty"`
	QName        string    `json:"qname,omitempty"`
}

type ConnQuery struct {
	From    time.Time
	To      time.Time
	PID     uint32
	Comm    string
	Cgroup  string
	DstPort uint16
	DstAddr string // 精确 IP 或 CIDR 前缀
	Status  string
	Limit   int
	Offset  int
}

type DNSQuery struct {
	From          time.Time
	To            time.Time
	PID           uint32
	Comm          string
	Cgroup        string
	Resolver      string
	RCode         string
	MinDurationMs float64
	Limit         int
	Offset        int
}

// Store 封装 SQLite，提供 WAL 模式、异步批量写入与 TTL 清理。
type Store struct {
	db       *sql.DB
	cfg      config.StorageConfig
	readOnly bool

	connCh  chan ConnectionRecord
	dnsCh   chan DNSRecord
	flushCh chan chan struct{}
	stopCh  chan struct{}
	wg      sync.WaitGroup

	dropped atomic.Uint64
	closed  atomic.Bool
}

// Open 打开或创建 SQLite 历史库，并启动批量写入与 TTL 清理协程。
func Open(cfg config.StorageConfig) (*Store, error) {
	dsn := cfg.Path
	if dsn == "" {
		dsn = ":memory:"
	}
	if dsn != ":memory:" {
		if dir := filepath.Dir(dsn); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create db directory %q: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dsn, err)
	}
	// 单连接串行化写入，避免 SQLITE_BUSY，同时保证 :memory: 共享同一实例。
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
	}
	if dsn != ":memory:" {
		pragmas = append([]string{"PRAGMA journal_mode=WAL;"}, pragmas...)
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite pragma %q: %w", p, err)
		}
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init sqlite schema: %w", err)
	}

	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 256
	}
	if cfg.FlushInterval.Duration <= 0 {
		cfg.FlushInterval.Duration = 500 * time.Millisecond
	}
	if cfg.Retention.Duration <= 0 {
		cfg.Retention.Duration = 24 * time.Hour
	}
	if cfg.CleanupInterval.Duration <= 0 {
		cfg.CleanupInterval.Duration = 5 * time.Minute
	}

	qCap := cfg.BatchSize * 16
	if qCap < 1024 {
		qCap = 1024
	}
	s := &Store{
		db:      db,
		cfg:     cfg,
		connCh:  make(chan ConnectionRecord, qCap),
		dnsCh:   make(chan DNSRecord, qCap),
		flushCh: make(chan chan struct{}, 4),
		stopCh:  make(chan struct{}),
	}
	s.wg.Add(1)
	go s.writerLoop()
	return s, nil
}

// OpenReadOnly 以只读模式打开已有 SQLite 文件（供 CLI query/dns --db 使用）。
func OpenReadOnly(path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("sqlite db %q: %w", path, err)
	}
	dsn := fmt.Sprintf("file:%s?mode=ro", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite read-only %q: %w", path, err)
	}
	db.SetMaxOpenConns(2)
	if _, err := db.Exec("PRAGMA busy_timeout=5000;"); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, readOnly: true}, nil
}

// EnqueueConnection 将已结束的连接加入批量落盘队列；队列满时丢弃并返回 false。
func (s *Store) EnqueueConnection(rec ConnectionRecord) bool {
	if s == nil || s.readOnly || s.closed.Load() {
		return false
	}
	select {
	case s.connCh <- rec:
		return true
	default:
		s.dropped.Add(1)
		return false
	}
}

// EnqueueDNS 将 DNS 记录加入批量落盘队列；队列满时丢弃并返回 false。
func (s *Store) EnqueueDNS(rec DNSRecord) bool {
	if s == nil || s.readOnly || s.closed.Load() {
		return false
	}
	select {
	case s.dnsCh <- rec:
		return true
	default:
		s.dropped.Add(1)
		return false
	}
}

// Dropped 返回因写队列满而丢弃的记录总数。
func (s *Store) Dropped() uint64 {
	if s == nil {
		return 0
	}
	return s.dropped.Load()
}

// Flush 阻塞等待当前缓冲中的全部记录提交到 SQLite。
func (s *Store) Flush() {
	if s == nil || s.readOnly || s.closed.Load() {
		return
	}
	done := make(chan struct{})
	select {
	case s.flushCh <- done:
		<-done
	case <-s.stopCh:
	}
}

// Close 排空待写入批次、提交事务并关闭 SQLite 连接。
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	if !s.readOnly {
		close(s.stopCh)
		s.wg.Wait()
	}
	return s.db.Close()
}

func (s *Store) writerLoop() {
	defer s.wg.Done()
	flushTicker := time.NewTicker(s.cfg.FlushInterval.Duration)
	cleanupTicker := time.NewTicker(s.cfg.CleanupInterval.Duration)
	defer flushTicker.Stop()
	defer cleanupTicker.Stop()

	connBatch := make([]ConnectionRecord, 0, s.cfg.BatchSize)
	dnsBatch := make([]DNSRecord, 0, s.cfg.BatchSize)

	commit := func() {
		if len(connBatch) > 0 {
			_ = s.insertConnections(connBatch)
			connBatch = connBatch[:0]
		}
		if len(dnsBatch) > 0 {
			_ = s.insertDNS(dnsBatch)
			dnsBatch = dnsBatch[:0]
		}
	}

	drainAll := func() {
		for {
			select {
			case c := <-s.connCh:
				connBatch = append(connBatch, c)
				if len(connBatch) >= s.cfg.BatchSize {
					commit()
				}
			case d := <-s.dnsCh:
				dnsBatch = append(dnsBatch, d)
				if len(dnsBatch) >= s.cfg.BatchSize {
					commit()
				}
			default:
				commit()
				return
			}
		}
	}

	for {
		select {
		case c := <-s.connCh:
			connBatch = append(connBatch, c)
			if len(connBatch) >= s.cfg.BatchSize {
				commit()
			}
		case d := <-s.dnsCh:
			dnsBatch = append(dnsBatch, d)
			if len(dnsBatch) >= s.cfg.BatchSize {
				commit()
			}
		case <-flushTicker.C:
			commit()
		case <-cleanupTicker.C:
			commit()
			_, _ = s.Cleanup(time.Now().UTC())
		case done := <-s.flushCh:
			drainAll()
			close(done)
		case <-s.stopCh:
			drainAll()
			return
		}
	}
}

func (s *Store) insertConnections(batch []ConnectionRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`
INSERT OR REPLACE INTO connections (
	id, sock_ptr, pid, tid, comm, cgroup_id, cgroup_path, container_id,
	family, protocol, direction, src_addr, src_port, dst_addr, dst_port,
	last_state, status, errno, start_time_ns, end_time_ns, duration_ns,
	handshake_ns, srtt_us, min_rtt_us, max_rtt_us, rtt_samples, retransmits, bytes_tx, bytes_rx
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()

	for _, r := range batch {
		endNs := r.StartTime.UnixNano()
		if r.EndTime != nil {
			endNs = r.EndTime.UnixNano()
		}
		if _, err := stmt.Exec(
			r.ID, int64(r.SockPtr), r.PID, r.TID, r.Comm, int64(r.CgroupID), r.CgroupPath, r.ContainerID,
			r.Family, r.Protocol, r.Direction, r.SrcAddr, r.SrcPort, r.DstAddr, r.DstPort,
			r.State, r.Status, r.Errno, r.StartTime.UnixNano(), endNs, r.DurationNs,
			r.HandshakeNs, r.SRTTUs, r.MinRTTUs, r.MaxRTTUs, r.RTTSamples, r.Retransmits, int64(r.BytesTX), int64(r.BytesRX),
		); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) insertDNS(batch []DNSRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`
INSERT INTO dns_queries (
	timestamp_ns, pid, tid, comm, cgroup_id, cgroup_path, container_id,
	resolver_addr, resolver_port, txid, rcode, rcode_num, duration_ns, qtype, qname
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()

	for _, r := range batch {
		if _, err := stmt.Exec(
			r.Timestamp.UnixNano(), r.PID, r.TID, r.Comm, int64(r.CgroupID), r.CgroupPath, r.ContainerID,
			r.ResolverAddr, r.ResolverPort, r.TxID, r.RCode, r.RCodeNum, r.DurationNs, r.QType, r.QName,
		); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// Cleanup 删除超出保留期（TTL）的历史记录，并按最大行数上限裁剪最旧批次。
func (s *Store) Cleanup(now time.Time) (int64, error) {
	if s == nil || s.readOnly {
		return 0, nil
	}
	cutoffNs := now.Add(-s.cfg.Retention.Duration).UnixNano()
	var totalDeleted int64

	if res, err := s.db.Exec(`DELETE FROM connections WHERE end_time_ns < ?`, cutoffNs); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			totalDeleted += n
		}
	} else {
		return totalDeleted, err
	}
	if res, err := s.db.Exec(`DELETE FROM dns_queries WHERE timestamp_ns < ?`, cutoffNs); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			totalDeleted += n
		}
	} else {
		return totalDeleted, err
	}

	if s.cfg.MaxConnections > 0 {
		res, err := s.db.Exec(`
DELETE FROM connections WHERE id IN (
	SELECT id FROM connections ORDER BY end_time_ns DESC LIMIT -1 OFFSET ?
)`, s.cfg.MaxConnections)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				totalDeleted += n
			}
		}
	}
	if s.cfg.MaxDNSQueries > 0 {
		res, err := s.db.Exec(`
DELETE FROM dns_queries WHERE id IN (
	SELECT id FROM dns_queries ORDER BY timestamp_ns DESC LIMIT -1 OFFSET ?
)`, s.cfg.MaxDNSQueries)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				totalDeleted += n
			}
		}
	}
	return totalDeleted, nil
}

// QueryConnections 按组合条件查询历史连接记录。
func (s *Store) QueryConnections(ctx context.Context, q ConnQuery) ([]ConnectionRecord, error) {
	if s == nil {
		return nil, nil
	}
	var where []string
	var args []any

	if !q.From.IsZero() {
		where = append(where, "end_time_ns >= ?")
		args = append(args, q.From.UnixNano())
	}
	if !q.To.IsZero() {
		where = append(where, "end_time_ns <= ?")
		args = append(args, q.To.UnixNano())
	}
	if q.PID > 0 {
		where = append(where, "pid = ?")
		args = append(args, q.PID)
	}
	if q.Comm != "" {
		where = append(where, "comm = ?")
		args = append(args, q.Comm)
	}
	if q.Cgroup != "" {
		where = append(where, "cgroup_path LIKE ?")
		args = append(args, "%"+q.Cgroup+"%")
	}
	if q.DstPort > 0 {
		where = append(where, "dst_port = ?")
		args = append(args, q.DstPort)
	}
	if q.Status != "" {
		where = append(where, "status = ?")
		args = append(args, q.Status)
	}

	var dstPrefix *netip.Prefix
	if q.DstAddr != "" {
		if strings.Contains(q.DstAddr, "/") {
			pfx, err := netip.ParsePrefix(q.DstAddr)
			if err != nil {
				return nil, fmt.Errorf("invalid dst_addr CIDR %q: %w", q.DstAddr, err)
			}
			dstPrefix = &pfx
		} else {
			where = append(where, "dst_addr = ?")
			args = append(args, q.DstAddr)
		}
	}

	limit := q.Limit
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	offset := q.Offset
	if offset < 0 {
		offset = 0
	}

	querySQL := `
SELECT id, sock_ptr, pid, tid, comm, cgroup_id, cgroup_path, container_id,
       family, protocol, direction, src_addr, src_port, dst_addr, dst_port,
       last_state, status, errno, start_time_ns, end_time_ns, duration_ns,
       handshake_ns, srtt_us, min_rtt_us, max_rtt_us, rtt_samples, retransmits, bytes_tx, bytes_rx
FROM connections`
	if len(where) > 0 {
		querySQL += " WHERE " + strings.Join(where, " AND ")
	}
	querySQL += " ORDER BY end_time_ns DESC"
	if dstPrefix == nil {
		querySQL += " LIMIT ? OFFSET ?"
		args = append(args, limit, offset)
	}

	rows, err := s.db.QueryContext(ctx, querySQL, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ConnectionRecord, 0, limit)
	skipped := 0
	for rows.Next() {
		var r ConnectionRecord
		var sockPtr, cgID, startNs, endNs, bytesTX, bytesRX int64
		if err := rows.Scan(
			&r.ID, &sockPtr, &r.PID, &r.TID, &r.Comm, &cgID, &r.CgroupPath, &r.ContainerID,
			&r.Family, &r.Protocol, &r.Direction, &r.SrcAddr, &r.SrcPort, &r.DstAddr, &r.DstPort,
			&r.State, &r.Status, &r.Errno, &startNs, &endNs, &r.DurationNs,
			&r.HandshakeNs, &r.SRTTUs, &r.MinRTTUs, &r.MaxRTTUs, &r.RTTSamples, &r.Retransmits, &bytesTX, &bytesRX,
		); err != nil {
			return nil, err
		}
		if dstPrefix != nil {
			addr, err := netip.ParseAddr(r.DstAddr)
			if err != nil || !dstPrefix.Contains(addr) {
				continue
			}
			if skipped < offset {
				skipped++
				continue
			}
		}

		r.SockPtr = uint64(sockPtr)
		r.CgroupID = uint64(cgID)
		r.StartTime = time.Unix(0, startNs).UTC()
		et := time.Unix(0, endNs).UTC()
		r.EndTime = &et
		r.DurationMs = float64(r.DurationNs) / 1e6
		r.HandshakeMs = float64(r.HandshakeNs) / 1e6
		r.BytesTX = uint64(bytesTX)
		r.BytesRX = uint64(bytesRX)
		out = append(out, r)
		if dstPrefix != nil && len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

// QueryDNS 按组合条件查询历史 DNS 记录。
func (s *Store) QueryDNS(ctx context.Context, q DNSQuery) ([]DNSRecord, error) {
	if s == nil {
		return nil, nil
	}
	var where []string
	var args []any

	if !q.From.IsZero() {
		where = append(where, "timestamp_ns >= ?")
		args = append(args, q.From.UnixNano())
	}
	if !q.To.IsZero() {
		where = append(where, "timestamp_ns <= ?")
		args = append(args, q.To.UnixNano())
	}
	if q.PID > 0 {
		where = append(where, "pid = ?")
		args = append(args, q.PID)
	}
	if q.Comm != "" {
		where = append(where, "comm = ?")
		args = append(args, q.Comm)
	}
	if q.Cgroup != "" {
		where = append(where, "cgroup_path LIKE ?")
		args = append(args, "%"+q.Cgroup+"%")
	}
	if q.Resolver != "" {
		where = append(where, "resolver_addr = ?")
		args = append(args, q.Resolver)
	}
	if q.RCode != "" {
		where = append(where, "(UPPER(rcode) = UPPER(?) OR CAST(rcode_num AS TEXT) = ?)")
		args = append(args, q.RCode, q.RCode)
	}
	if q.MinDurationMs > 0 {
		where = append(where, "duration_ns >= ?")
		args = append(args, int64(q.MinDurationMs*1e6))
	}

	limit := q.Limit
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	offset := q.Offset
	if offset < 0 {
		offset = 0
	}

	querySQL := `
SELECT timestamp_ns, pid, tid, comm, cgroup_id, cgroup_path, container_id,
       resolver_addr, resolver_port, txid, rcode, rcode_num, duration_ns, qtype, qname
FROM dns_queries`
	if len(where) > 0 {
		querySQL += " WHERE " + strings.Join(where, " AND ")
	}
	querySQL += " ORDER BY timestamp_ns DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, querySQL, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]DNSRecord, 0, limit)
	for rows.Next() {
		var r DNSRecord
		var tsNs, cgID int64
		if err := rows.Scan(
			&tsNs, &r.PID, &r.TID, &r.Comm, &cgID, &r.CgroupPath, &r.ContainerID,
			&r.ResolverAddr, &r.ResolverPort, &r.TxID, &r.RCode, &r.RCodeNum, &r.DurationNs, &r.QType, &r.QName,
		); err != nil {
			return nil, err
		}
		r.Timestamp = time.Unix(0, tsNs).UTC()
		r.CgroupID = uint64(cgID)
		r.DurationMs = float64(r.DurationNs) / 1e6
		out = append(out, r)
	}
	return out, rows.Err()
}
