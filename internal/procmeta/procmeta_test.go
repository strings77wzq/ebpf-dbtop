package procmeta

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractContainerID(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "cgroup-v2-docker-scope",
			raw:  "0::/system.slice/docker-" + id + ".scope\n",
			want: id,
		},
		{
			name: "cgroup-v1-docker-path",
			raw:  "12:memory:/docker/" + id + "\n",
			want: id,
		},
		{
			name: "cgroup-v2-containerd",
			raw:  "0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-" + id + ".scope\n",
			want: id,
		},
		{
			name: "host-process",
			raw:  "0::/user.slice/user-1000.slice/session-1.scope\n",
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExtractContainerID(tc.raw); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolverDockerUnixSocketLookup(t *testing.T) {
	const cid = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	tmp := t.TempDir()

	// Create fake /proc/4242/stat and /proc/4242/cgroup.
	pidDir := filepath.Join(tmp, "proc", "4242")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte("4242 (orders-api) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::/system.slice/docker-"+cid+".scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Spin up a tiny Unix socket HTTP server mimicking Docker Engine API.
	sockPath := filepath.Join(tmp, "docker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/containers/"+cid+"/json" {
				_, _ = w.Write([]byte(`{"Name":"/orders-api"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	res := newResolverWithPaths(filepath.Join(tmp, "proc"), sockPath)
	info := res.Resolve(4242, "orders-api")
	if info.ContainerName != "orders-api" || info.Label != "ctr:orders-api" {
		t.Fatalf("unexpected resolved container info: %+v", info)
	}
}
