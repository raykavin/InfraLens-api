package sshclient

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/raykavin/infra-lens/internal/domain/docker"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

const (
	webID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	jobID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	gone  = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// Fixtures trimmed from real Engine API 1.45 responses. The inspect body
// carries an env secret and arbitrary labels that must never surface.
var dockerFixtures = map[string]string{
	"/v1.45/info":            `{"ServerVersion":"27.3.1","NCPU":4,"MemTotal":8589934592,"Name":"host"}`,
	"/v1.45/containers/json": `[{"Id":"` + webID + `"},{"Id":"` + jobID + `"},{"Id":"` + gone + `"}]`,
	"/v1.45/containers/" + webID + "/json": `{"Id":"` + webID + `","Name":"/shop-api-1","Created":"2026-01-01T10:00:00.5Z",
		"Image":"sha256:1111","RestartCount":2,
		"State":{"Status":"running","ExitCode":0,"StartedAt":"2026-01-02T08:00:00.123456789Z","FinishedAt":"0001-01-01T00:00:00Z",
			"Health":{"Status":"healthy","Log":[{"Output":"ok"}]}},
		"Config":{"Image":"registry:5000/shop/api:1.4","Env":["DB_PASSWORD=hunter2"],
			"Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"api",
				"com.docker.compose.container-number":"1","secret.token":"s3cr3t"}},
		"HostConfig":{"RestartPolicy":{"Name":"on-failure","MaximumRetryCount":5},"NanoCpus":1500000000,"Memory":536870912},
		"NetworkSettings":{"Ports":{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"80"}],"9090/tcp":null},
			"Networks":{"shop_default":{"IPAddress":"172.18.0.2"}}},
		"Mounts":[{"Type":"volume","Name":"shop_data","Source":"/var/lib/docker/volumes/shop_data/_data","Destination":"/data","RW":true},
			{"Type":"bind","Source":"/etc/shop","Destination":"/config","RW":false}]}`,
	"/v1.45/containers/" + jobID + "/json": `{"Id":"` + jobID + `","Name":"/backup","Created":"2026-01-01T10:00:00Z",
		"Image":"sha256:2222","RestartCount":0,
		"State":{"Status":"exited","ExitCode":137,"StartedAt":"2026-01-02T08:00:00Z","FinishedAt":"2026-01-02T09:00:00Z"},
		"Config":{"Image":"alpine","Labels":null},"HostConfig":{"RestartPolicy":{"Name":"no"}},
		"NetworkSettings":{"Networks":{}},"Mounts":[]}`,
	"/v1.45/containers/" + webID + "/stats": `{"read":"2026-01-02T08:30:00.123Z",
		"pids_stats":{"current":7},
		"cpu_stats":{"cpu_usage":{"total_usage":90000000000},"online_cpus":4},
		"memory_stats":{"usage":300000000,"limit":536870912,"stats":{"inactive_file":100000000}},
		"networks":{"eth0":{"rx_bytes":1000,"tx_bytes":2000},"eth1":{"rx_bytes":10,"tx_bytes":20}},
		"blkio_stats":{"io_service_bytes_recursive":[{"op":"read","value":4096},{"op":"write","value":8192},
			{"op":"Read","value":4},{"op":"Write","value":8}]}}`,
}

// dockerServer answers the preflight with preflight and serves the
// fixtures over the dial-stdio stream, recording the requested paths.
func dockerServer(t *testing.T, preflight string) (*testServer, *[]string) {
	srv := newTestServer(t)
	var paths []string
	srv.exec = func(cmd string, ch ssh.Channel) uint32 {
		if cmd != dockerDialStdio {
			_, _ = ch.Write([]byte(preflight))
			return 0
		}
		br := bufio.NewReader(ch)
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return 0
			}
			srv.mu.Lock()
			paths = append(paths, req.URL.Path)
			srv.mu.Unlock()
			rec := httptest.NewRecorder()
			body, ok := dockerFixtures[req.URL.Path]
			status := http.StatusOK
			if !ok {
				body, status = `{"message":"No such container"}`, http.StatusNotFound
			}
			rec.Header().Set("Content-Type", "application/json")
			rec.Header().Set("Content-Length", strconv.Itoa(len(body)))
			rec.WriteHeader(status)
			_, _ = rec.WriteString(body)
			if err := rec.Result().Write(ch); err != nil {
				return 0
			}
		}
	}
	return srv, &paths
}

func TestCollectDocker_InventoryAndStatsOverOneStream(t *testing.T) {
	srv, paths := dockerServer(t, "@@api 1.45\n")
	target := port.SSHTarget{
		Host:           "127.0.0.1",
		Port:           srv.port(),
		User:           "monitor",
		TrustedHostKey: srv.trusted(),
	}
	snap, err := client().CollectDocker(context.Background(), target, port.SSHAuth{Password: srv.password})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Daemon.Version != "27.3.1" || snap.Daemon.APIVersion != "1.45" || snap.Daemon.CPUs != 4 {
		t.Fatalf("daemon %+v", snap.Daemon)
	}
	if len(snap.Containers) != 2 {
		t.Fatalf("a container removed between list and inspect is skipped: %+v", snap.Containers)
	}
	web, job := snap.Containers[0], snap.Containers[1]
	if web.Name != "shop-api-1" || web.Image != "registry:5000/shop/api:1.4" || web.ImageID != "sha256:1111" ||
		web.ComposeProject != "shop" || web.ComposeService != "api" || docker.IdentityKey(web) != "compose:shop/api/1" ||
		web.Health != docker.HealthHealthy || web.RestartCount != 2 || web.RestartPolicy != "on-failure:5" ||
		*web.CPULimit != 1.5 || *web.MemoryLimit != 512<<20 || web.FinishedAt != nil || web.ExitCode != nil {
		t.Fatalf("web %+v", web)
	}
	// At the database's precision: the stored copy of a start time must equal the next reading.
	if want := time.Date(2026, 1, 2, 8, 0, 0, 123456000, time.UTC); web.StartedAt == nil || !web.StartedAt.Equal(want) {
		t.Fatalf("started at %v, want %v", web.StartedAt, want)
	}
	if len(web.Ports) != 2 || web.Ports[0].HostPort != "80" || web.Ports[1].HostPort != "" ||
		web.Networks[0].Name != "shop_default" || web.Mounts[0].Source != "shop_data" || !web.Mounts[1].ReadOnly {
		t.Fatalf("ports/networks/mounts %+v %+v %+v", web.Ports, web.Networks, web.Mounts)
	}
	if job.State != docker.StateExited || *job.ExitCode != 137 || job.Health != docker.HealthNone || job.CPULimit != nil {
		t.Fatalf("job %+v", job)
	}
	st, ok := snap.Stats[webID]
	if !ok || len(snap.Stats) != 1 {
		t.Fatal("stats are read for running containers only")
	}
	if *st.CPUTotalNS != 90e9 || *st.MemUsed != 200000000 || *st.NetRx != 1010 || *st.NetTx != 2020 ||
		*st.BlkRead != 4100 || *st.BlkWrite != 8200 || *st.PIDs != 7 || st.OnlineCPUs != 4 {
		t.Fatalf("stats %+v", st)
	}
	dump := strings.ToLower(strings.Join([]string{web.Name, web.Image, web.ComposeProject, web.RestartPolicy}, " "))
	for _, secret := range []string{"hunter2", "s3cr3t", "db_password"} {
		if strings.Contains(dump, secret) {
			t.Fatal("env values or arbitrary labels leaked")
		}
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.execs) != 2 || srv.execs[1] != dockerDialStdio {
		t.Fatalf("one preflight and a single API stream expected, got %q", srv.execs)
	}
	if len(*paths) != 6 {
		t.Fatalf("requests %v", *paths)
	}
}

func TestCollectDocker_ClassifiesFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		preflight string
		want      vo.ErrorCategory
	}{
		"not installed": {"@@missing\n", vo.ErrDockerNotInstalled},
		"permission": {"@@api \npermission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock\n",
			vo.ErrDockerPermission},
		"daemon down": {"Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n",
			vo.ErrDockerUnavailable},
		"garbage": {"something else\n", vo.ErrDockerAPI},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := dockerServer(t, tc.preflight)
			target := port.SSHTarget{
				Host:           "127.0.0.1",
				Port:           srv.port(),
				User:           "monitor",
				TrustedHostKey: srv.trusted(),
			}
			_, err := client().CollectDocker(context.Background(), target, port.SSHAuth{Password: srv.password})
			if cat := port.CategoryOf(err); cat != tc.want || !cat.IsDocker() {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Run("authentication failure is a host problem", func(t *testing.T) {
		srv, _ := dockerServer(t, "@@api 1.45\n")
		target := port.SSHTarget{
			Host:           "127.0.0.1",
			Port:           srv.port(),
			User:           "monitor",
			TrustedHostKey: srv.trusted(),
		}
		_, err := client().CollectDocker(context.Background(), target, port.SSHAuth{Password: "wrong"})
		if cat := port.CategoryOf(err); cat != vo.ErrAuthFailed || cat.IsDocker() {
			t.Fatalf("got %v", err)
		}
	})
}
