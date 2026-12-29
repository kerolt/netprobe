package cgroup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseContainerInfo(t *testing.T) {
	tests := []struct {
		path      string
		wantCID   string
		wantLabel string
	}{
		{
			path:      "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_abcd_ef01.slice/cri-containerd-abcdef0123456789abcdef0123456789.scope",
			wantCID:   "abcdef0123456789abcdef0123456789",
			wantLabel: "pod:12345678/abcdef012345",
		},
		{
			path:      "/system.slice/docker-0123456789abcdef0123456789abcdef.scope",
			wantCID:   "0123456789abcdef0123456789abcdef",
			wantLabel: "ctr:0123456789ab",
		},
		{
			path:      "/system.slice/nginx.service",
			wantCID:   "",
			wantLabel: "nginx.service",
		},
		{
			path:      "/",
			wantCID:   "",
			wantLabel: "/",
		},
	}

	for _, tc := range tests {
		cid, _, label := ParseContainerInfo(tc.path)
		if cid != tc.wantCID || label != tc.wantLabel {
			t.Errorf("ParseContainerInfo(%q) = (%q, %q), want (%q, %q)",
				tc.path, cid, label, tc.wantCID, tc.wantLabel)
		}
	}
}

func TestResolverTempTree(t *testing.T) {
	root := t.TempDir()
	svcDir := filepath.Join(root, "system.slice", "demo.service")
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	res := NewResolver(root)
	id, err := res.ResolveIDByPath("/system.slice/demo.service")
	if err != nil {
		t.Fatalf("ResolveIDByPath failed: %v", err)
	}
	info := res.Resolve(id)
	if info.Path != "/system.slice/demo.service" {
		t.Fatalf("Resolve(%d).Path = %q, want /system.slice/demo.service", id, info.Path)
	}
	if info.Label != "demo.service" {
		t.Fatalf("Resolve(%d).Label = %q, want demo.service", id, info.Label)
	}
}
