GO ?= go
CLANG ?= clang
BPFTOOL ?= bpftool
BINARY := ebpf-dbtop

.PHONY: all vmlinux generate build test dag-check verify e2e clean

all: build

vmlinux:
	@mkdir -p bpf
	@if [ ! -f bpf/vmlinux.h ]; then \
		$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h; \
	fi

generate: vmlinux
	$(GO) generate ./internal/probe/...

build: generate
	$(GO) build -o $(BINARY) ./cmd/ebpf-dbtop

test:
	$(GO) vet ./...
	$(GO) test -race -v ./...

dag-check:
	@set -e; \
	cmd_bad=$$($(GO) list -f '{{range .Imports}}{{println .}}{{end}}' ./cmd/ebpf-dbtop | grep '^github.com/strings77wzq/ebpf-dbtop/' | grep -v '^github.com/strings77wzq/ebpf-dbtop/internal/app$$' || true); \
	if [ -n "$$cmd_bad" ]; then echo "DAG violation in cmd/ebpf-dbtop: $$cmd_bad"; exit 1; fi; \
	for pkg in probe procmeta protocol aggregator ui; do \
		bad=$$($(GO) list -f '{{range .Imports}}{{println .}}{{end}}' "./internal/$$pkg" | grep '^github.com/strings77wzq/ebpf-dbtop/' || true); \
		if [ -n "$$bad" ]; then echo "DAG violation in internal/$$pkg: $$bad"; exit 1; fi; \
	done; \
	echo "DAG boundary check passed."

verify: generate dag-check
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:" && gofmt -l . && exit 1)
	$(GO) vet ./...
	$(GO) test -race -v ./...
	$(GO) test -tags=e2e -c -o /dev/null ./e2e/...
	$(GO) build -o $(BINARY) ./cmd/ebpf-dbtop

e2e:
	@./scripts/run-e2e.sh

clean:
	rm -f $(BINARY) bpf/vmlinux.h
