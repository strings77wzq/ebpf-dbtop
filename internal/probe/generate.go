package probe

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type db_event dbtap ../../bpf/dbtap.c -- -I../../bpf
