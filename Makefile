GO ?= go
CLANG ?= clang
BPFTOOL ?= bpftool
BINARY := ebpf-dbtop

.PHONY: all vmlinux generate build test verify clean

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

verify: generate
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:" && gofmt -l . && exit 1)
	$(GO) vet ./...
	$(GO) test -race -v ./...
	$(GO) build -o $(BINARY) ./cmd/ebpf-dbtop

clean:
	rm -f $(BINARY) bpf/vmlinux.h
