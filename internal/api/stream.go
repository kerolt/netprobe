package api

import (
	"bufio"
	"encoding/json"
	"io"
	"sync"
	"sync/atomic"

	"github.com/kerolt/netprobe/internal/events"
)

// StreamFilter 定义实时 NDJSON 订阅方的事件过滤条件。
type StreamFilter struct {
	EventType string
	PID       uint32
	Comm      string
	DstPort   uint16
}

func (f StreamFilter) match(ev events.Event) bool {
	switch ev.Kind {
	case events.EventDNS:
		if ev.DNS == nil {
			return false
		}
		if f.EventType != "" && f.EventType != ev.DNS.TypeName {
			return false
		}
		if f.PID > 0 && ev.DNS.PID != f.PID {
			return false
		}
		if f.Comm != "" && ev.DNS.Comm != f.Comm {
			return false
		}
		if f.DstPort > 0 && ev.DNS.ResolverPort != f.DstPort {
			return false
		}
		return true
	default:
		if ev.TCP == nil {
			return false
		}
		if f.EventType != "" && f.EventType != ev.TCP.TypeName {
			return false
		}
		if f.PID > 0 && ev.TCP.PID != f.PID {
			return false
		}
		if f.Comm != "" && ev.TCP.Comm != f.Comm {
			return false
		}
		if f.DstPort > 0 && ev.TCP.DstPort != f.DstPort && ev.TCP.SrcPort != f.DstPort {
			return false
		}
		return true
	}
}

type subscriber struct {
	filter StreamFilter
	ch     chan []byte
}

// StreamHub 将解码事件以 JSONL 格式广播给可选文件/标准输出以及 HTTP 实时订阅方。
type StreamHub struct {
	mu     sync.RWMutex
	subs   map[uint64]*subscriber
	nextID uint64

	fileCh   chan []byte
	fileStop chan struct{}
	fileWG   sync.WaitGroup

	dropped atomic.Uint64
	closed  atomic.Bool
}

// NewStreamHub 创建事件流分发中心；当 out 非空时异步写入 JSONL 行。
func NewStreamHub(out io.Writer, bufSize int) *StreamHub {
	if bufSize <= 0 {
		bufSize = 4096
	}
	h := &StreamHub{
		subs: make(map[uint64]*subscriber),
	}
	if out != nil {
		h.fileCh = make(chan []byte, bufSize)
		h.fileStop = make(chan struct{})
		h.fileWG.Add(1)
		go h.fileLoop(out)
	}
	return h
}

func (h *StreamHub) fileLoop(out io.Writer) {
	defer h.fileWG.Done()
	bw := bufio.NewWriterSize(out, 64*1024)
	defer bw.Flush()

	writeLine := func(line []byte) {
		_, _ = bw.Write(line)
		_ = bw.WriteByte('\n')
		if len(h.fileCh) == 0 {
			_ = bw.Flush()
		}
	}

	for {
		select {
		case line := <-h.fileCh:
			writeLine(line)
		case <-h.fileStop:
			for {
				select {
				case line := <-h.fileCh:
					writeLine(line)
				default:
					return
				}
			}
		}
	}
}

// Publish 在存在消费方时将事件序列化一次并无阻塞分发。
func (h *StreamHub) Publish(ev events.Event) {
	if h == nil || h.closed.Load() {
		return
	}

	h.mu.RLock()
	hasSubs := len(h.subs) > 0
	h.mu.RUnlock()

	if h.fileCh == nil && !hasSubs {
		return
	}

	var payload any
	if ev.Kind == events.EventDNS {
		payload = ev.DNS
	} else {
		payload = ev.TCP
	}
	if payload == nil {
		return
	}
	line, err := json.Marshal(payload)
	if err != nil {
		return
	}

	if h.fileCh != nil {
		select {
		case h.fileCh <- line:
		default:
			h.dropped.Add(1)
		}
	}

	if hasSubs {
		h.mu.RLock()
		for _, sub := range h.subs {
			if !sub.filter.match(ev) {
				continue
			}
			select {
			case sub.ch <- line:
			default:
				// 慢速 HTTP 客户端独立丢帧，不阻塞 eBPF 采集主路径。
			}
		}
		h.mu.RUnlock()
	}
}

// Subscribe 注册一个实时 HTTP NDJSON 订阅方，返回数据通道和取消函数。
func (h *StreamHub) Subscribe(filter StreamFilter) (<-chan []byte, func()) {
	ch := make(chan []byte, 256)
	h.mu.Lock()
	h.nextID++
	id := h.nextID
	h.subs[id] = &subscriber{filter: filter, ch: ch}
	h.mu.Unlock()

	return ch, func() {
		h.mu.Lock()
		if sub, ok := h.subs[id]; ok {
			delete(h.subs, id)
			close(sub.ch)
		}
		h.mu.Unlock()
	}
}

// Dropped 返回因文件/标准输出写队列满而丢弃的 JSONL 行数。
func (h *StreamHub) Dropped() uint64 {
	if h == nil {
		return 0
	}
	return h.dropped.Load()
}

// Close 刷盘并关闭 JSONL 写入协程。
func (h *StreamHub) Close() {
	if h == nil || !h.closed.CompareAndSwap(false, true) {
		return
	}
	if h.fileStop != nil {
		close(h.fileStop)
		h.fileWG.Wait()
	}
}
