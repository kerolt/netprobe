VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.Version=$(VERSION) -X main.Commit=$(COMMIT) -X main.BuildDate=$(DATE)

.PHONY: all vmlinux generate build build-integration test test-integration vet lint clean

all: build

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/include/vmlinux.h

generate: vmlinux
	go generate ./internal/bpf/...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/netprobe ./cmd/netprobe

build-integration:
	go test -race -tags=integration -c ./test/integration/... -o bin/integration.test

test:
	go test -race -count=1 ./...

test-integration:
	go test -race -v -tags=integration ./test/integration/...

vet:
	go vet ./...

lint: vet
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not installed; ran go vet instead"; \
	fi

clean:
	rm -rf bin/
