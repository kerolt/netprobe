package cgroup

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const DefaultMountPath = "/sys/fs/cgroup"

// Info 描述解析后的 Linux cgroup v2 目录及容器信息。
type Info struct {
	ID          uint64
	Path        string
	ContainerID string
	PodUID      string
	Label       string
}

// Resolver 将 cgroup v2 inode ID 映射为相对路径和可选容器元数据。
type Resolver struct {
	root          string
	refreshMinGap time.Duration
	maxEntries    int

	mu          sync.RWMutex
	byID        map[uint64]Info
	lastRefresh time.Time
}

// NewResolver 创建以 root 为根目录的 cgroup v2 解析器（默认 /sys/fs/cgroup）。
func NewResolver(root string) *Resolver {
	if root == "" {
		root = DefaultMountPath
	}
	r := &Resolver{
		root:          root,
		refreshMinGap: 2 * time.Second,
		maxEntries:    32768,
		byID:          make(map[uint64]Info, 256),
	}
	_ = r.Refresh()
	return r
}

// Resolve 查询 cgroup ID，未命中时最多每 refreshMinGap 刷新一次目录索引。
func (r *Resolver) Resolve(id uint64) Info {
	if id == 0 {
		return Info{ID: 0, Path: "/", Label: "/"}
	}

	r.mu.RLock()
	info, ok := r.byID[id]
	needRefresh := !ok && time.Since(r.lastRefresh) >= r.refreshMinGap
	r.mu.RUnlock()

	if ok {
		return info
	}
	if needRefresh {
		_ = r.Refresh()
		r.mu.RLock()
		info, ok = r.byID[id]
		r.mu.RUnlock()
		if ok {
			return info
		}
	}

	fallback := fmt.Sprintf("cgroup:%d", id)
	return Info{ID: id, Path: fallback, Label: fallback}
}

// Refresh 遍历 cgroup v2 目录树并建立 inode -> Info 索引。
func (r *Resolver) Refresh() error {
	updated := make(map[uint64]Info, 256)
	err := filepath.WalkDir(r.root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if len(updated) >= r.maxEntries {
			return fs.SkipAll
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		rel, err := filepath.Rel(r.root, p)
		if err != nil || rel == "." {
			rel = "/"
		} else {
			rel = "/" + filepath.ToSlash(rel)
		}
		cid, podUID, label := ParseContainerInfo(rel)
		updated[st.Ino] = Info{
			ID:          st.Ino,
			Path:        rel,
			ContainerID: cid,
			PodUID:      podUID,
			Label:       label,
		}
		return nil
	})

	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastRefresh = time.Now()
	if len(updated) > 0 {
		r.byID = updated
	}
	return err
}

// ResolveIDByPath 将 cgroup 路径（相对或绝对）解析为对应的 inode ID。
func (r *Resolver) ResolveIDByPath(cgPath string) (uint64, error) {
	full := cgPath
	if !strings.HasPrefix(cgPath, r.root) {
		full = filepath.Join(r.root, strings.TrimPrefix(cgPath, "/"))
	}
	fi, err := os.Stat(full)
	if err != nil {
		return 0, fmt.Errorf("stat cgroup %q: %w", full, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("cannot read inode for cgroup %q", full)
	}
	return st.Ino, nil
}

// ParseContainerInfo 从 cgroup v2 路径中提取容器 ID、Pod UID 和简洁的展示/指标标签。
func ParseContainerInfo(cgPath string) (containerID, podUID, label string) {
	if cgPath == "" || cgPath == "/" {
		return "", "", "/"
	}
	parts := strings.Split(strings.Trim(cgPath, "/"), "/")
	for _, seg := range parts {
		if strings.HasSuffix(seg, ".slice") {
			if idx := strings.Index(seg, "-pod"); idx >= 0 {
				uid := strings.TrimSuffix(seg[idx+4:], ".slice")
				uid = strings.ReplaceAll(uid, "_", "-")
				if len(uid) >= 8 {
					podUID = uid
				}
			}
		} else if strings.HasPrefix(seg, "pod") && len(seg) > 12 {
			podUID = strings.TrimPrefix(seg, "pod")
		}

		if cid := extractContainerID(seg); cid != "" {
			containerID = cid
		}
	}

	if containerID != "" {
		short := containerID
		if len(short) > 12 {
			short = short[:12]
		}
		if podUID != "" {
			shortPod := podUID
			if len(shortPod) > 8 {
				shortPod = shortPod[:8]
			}
			return containerID, podUID, fmt.Sprintf("pod:%s/%s", shortPod, short)
		}
		return containerID, podUID, "ctr:" + short
	}

	last := parts[len(parts)-1]
	if len(last) > 48 {
		last = last[:48]
	}
	return "", podUID, last
}

func extractContainerID(seg string) string {
	prefixes := []string{
		"cri-containerd-",
		"crio-",
		"docker-",
		"libpod-",
		"containerd-",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(seg, p) {
			id := strings.TrimPrefix(seg, p)
			id = strings.TrimSuffix(id, ".scope")
			if isHexID(id) {
				return id
			}
		}
	}
	// cgroupfs 直接命名的容器目录（64 位十六进制 ID）。
	if len(seg) == 64 && isHexID(seg) {
		return seg
	}
	return ""
}

func isHexID(s string) bool {
	if len(s) < 12 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
