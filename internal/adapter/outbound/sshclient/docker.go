package sshclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/raykavin/infra-lens/internal/domain/docker"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// dockerPreflight checks that the docker CLI exists and that the
// monitoring user can reach the daemon, printing the daemon API version.
// It is a constant: nothing is interpolated into it, it changes nothing
// on the server and needs no root (only access to the Docker socket).
const dockerPreflight = `if ! command -v docker >/dev/null 2>&1; then echo "@@missing"; exit 0; fi
docker version --format '@@api {{.Server.APIVersion}}' 2>&1`

// dockerDialStdio proxies the local Docker socket over the SSH session's
// stdin/stdout, so the Engine API (structured JSON) is used without
// exposing it on the network or installing anything.
const dockerDialStdio = "exec docker system dial-stdio"

const (
	maxDockerList  = 8 << 20
	maxDockerDoc   = 1 << 20
	maxPreflightIO = 64 << 10
)

var (
	apiVersionRe  = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	containerIDRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
)

var _ port.DockerCollector = (*Client)(nil)

// CollectDocker reads the inventory and the stats of running containers
// over one SSH connection: one session for the preflight, then the Engine
// API requests over a single proxied stream. Stats that cannot be read
// leave their container without metrics; an incomplete inventory fails
// the whole collection (it would look like removed containers).
func (c *Client) CollectDocker(ctx context.Context, t port.SSHTarget, auth port.SSHAuth) (docker.Snapshot, error) {
	var snap docker.Snapshot
	err := c.borrow(ctx, t, auth, func(l *lease) error {
		out, err := c.run(ctx, l, dockerPreflight, maxPreflightIO)
		if err != nil {
			return err
		}
		api, err := parsePreflight(out)
		if err != nil {
			return err
		}
		a := newDockerAPI(l.Client, api)
		// Ends dial-stdio on the server: a persistent connection outlives
		// the collection.
		defer a.close()
		snap, err = collectDockerAPI(ctx, a)
		return err
	})
	return snap, err
}

// parsePreflight interprets the preflight output.
func parsePreflight(out []byte) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "@@missing" {
			return "", dockerErr(vo.ErrDockerNotInstalled, "docker command not found")
		}
		if v, ok := strings.CutPrefix(line, "@@api "); ok && apiVersionRe.MatchString(strings.TrimSpace(v)) {
			return strings.TrimSpace(v), nil
		}
	}
	lower := strings.ToLower(string(out))
	switch {
	case strings.Contains(lower, "permission denied"):
		return "", dockerErr(vo.ErrDockerPermission, "permission denied on the Docker socket")
	case strings.Contains(lower, "cannot connect to the docker daemon"), strings.Contains(lower, "is the docker daemon running"),
		strings.Contains(lower, "error during connect"):
		return "", dockerErr(vo.ErrDockerUnavailable, "docker daemon not reachable")
	}
	return "", dockerErr(vo.ErrDockerAPI, "unexpected docker version output")
}

func dockerErr(cat vo.ErrorCategory, msg string) error {
	return &port.SSHError{
		Category: cat,
		Err:      errors.New(msg),
	}
}

type dockerAPI struct {
	hc   *http.Client
	tr   *http.Transport
	base string
}

func newDockerAPI(cl *ssh.Client, api string) *dockerAPI {
	tr := &http.Transport{
		DialContext:        func(context.Context, string, string) (net.Conn, error) { return dialStdio(cl) },
		MaxConnsPerHost:    1, // one proxied stream, requests reuse it in sequence
		MaxIdleConns:       1,
		DisableCompression: true,
	}
	return &dockerAPI{
		hc:   &http.Client{Transport: tr},
		tr:   tr,
		base: "http://docker/v" + api,
	}
}

// close ends the proxied stream kept for the next request.
func (a *dockerAPI) close() { a.tr.CloseIdleConnections() }

type httpStatusError int

func (e httpStatusError) Error() string { return "docker api status " + strconv.Itoa(int(e)) }

func (a *dockerAPI) get(ctx context.Context, path string, limit int64, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+path, nil)
	if err != nil {
		return err
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // body fully read or abandoned on error
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, limit)) // keep the stream reusable
		return httpStatusError(resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(dst); err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, limit)) // drain so the stream is reused
	return nil
}

// apiErr classifies an Engine API failure. The host answered the SSH
// connection, so anything here is a Docker problem, except shutdown.
func apiErr(ctx context.Context, err error) error {
	var status httpStatusError
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return &port.SSHError{
			Category: vo.ErrCanceled,
			Err:      err,
		}
	case errors.As(err, &status), errors.As(err, &syntax), errors.As(err, &typ), errors.Is(err, io.ErrUnexpectedEOF):
		return &port.SSHError{
			Category: vo.ErrDockerAPI,
			Err:      err,
		}
	}
	return &port.SSHError{
		Category: vo.ErrDockerUnavailable,
		Err:      err,
	}
}

func collectDockerAPI(ctx context.Context, a *dockerAPI) (docker.Snapshot, error) {
	var info struct {
		ServerVersion string
		NCPU          int
		MemTotal      int64
	}
	if err := a.get(ctx, "/info", maxDockerDoc, &info); err != nil {
		return docker.Snapshot{}, apiErr(ctx, err)
	}
	snap := docker.Snapshot{
		Daemon: docker.Daemon{
			Version:     info.ServerVersion,
			APIVersion:  strings.TrimPrefix(a.base, "http://docker/v"),
			CPUs:        info.NCPU,
			MemoryBytes: info.MemTotal,
		},
		Stats: map[string]docker.Stats{},
	}
	var list []struct {
		ID string `json:"Id"`
	}
	if err := a.get(ctx, "/containers/json?all=1", maxDockerList, &list); err != nil {
		return docker.Snapshot{}, apiErr(ctx, err)
	}
	for _, it := range list {
		if !containerIDRe.MatchString(it.ID) {
			return docker.Snapshot{}, dockerErr(vo.ErrDockerAPI, "invalid container id")
		}
		var raw inspectJSON
		err := a.get(ctx, "/containers/"+it.ID+"/json", maxDockerDoc, &raw)
		var status httpStatusError
		if errors.As(err, &status) && status == http.StatusNotFound {
			continue // removed between the list and the inspection
		}
		if err != nil {
			return docker.Snapshot{}, apiErr(ctx, err)
		}
		snap.Containers = append(snap.Containers, raw.container())
	}
	for _, ct := range snap.Containers {
		if ct.State != docker.StateRunning {
			continue
		}
		if ctx.Err() != nil {
			break // keep the complete inventory and the stats read so far
		}
		var raw statsJSON
		if err := a.get(ctx, "/containers/"+ct.ID+"/stats?stream=false&one-shot=true", maxDockerDoc, &raw); err != nil {
			continue // this container stays without metrics in this collection
		}
		if st, ok := raw.stats(info.NCPU); ok {
			snap.Stats[ct.ID] = st
		}
	}
	return snap, nil
}

// inspectJSON is the allowlist decoded from GET /containers/{id}/json.
// Config.Env and labels other than the Compose ones are never decoded.
type inspectJSON struct {
	ID           string `json:"Id"`
	Name         string
	Created      string
	Image        string // image ID
	RestartCount int
	State        struct {
		Status     string
		ExitCode   int
		StartedAt  string
		FinishedAt string
		Health     *struct{ Status string }
	}
	Config struct {
		Image  string
		Labels struct {
			Project string `json:"com.docker.compose.project"`
			Service string `json:"com.docker.compose.service"`
			Number  string `json:"com.docker.compose.container-number"`
		}
	}
	HostConfig struct {
		RestartPolicy struct {
			Name              string
			MaximumRetryCount int
		}
		NanoCPUs  int64 `json:"NanoCpus"`
		CPUQuota  int64 `json:"CpuQuota"`
		CPUPeriod int64 `json:"CpuPeriod"`
		Memory    int64
	}
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string
		}
		Networks map[string]struct{ IPAddress string }
	}
	Mounts []struct {
		Type, Name, Source, Destination string
		RW                              bool
	}
}

func (r inspectJSON) container() docker.Container {
	c := docker.Container{
		ID:             r.ID,
		Name:           strings.TrimPrefix(r.Name, "/"),
		Image:          r.Config.Image,
		ImageID:        r.Image,
		ComposeProject: r.Config.Labels.Project,
		ComposeService: r.Config.Labels.Service,
		ComposeNumber:  r.Config.Labels.Number,
		State:          r.State.Status,
		Health:         docker.HealthNone,
		CreatedAt:      dockerTime(r.Created),
		StartedAt:      dockerTime(r.State.StartedAt),
		FinishedAt:     dockerTime(r.State.FinishedAt),
		RestartCount:   r.RestartCount,
		RestartPolicy:  r.HostConfig.RestartPolicy.Name,
	}
	if r.State.Health != nil && r.State.Health.Status != "" {
		c.Health = r.State.Health.Status
	}
	if c.State == docker.StateExited || c.State == docker.StateDead {
		code := r.State.ExitCode
		c.ExitCode = &code
	}
	if c.RestartPolicy == "on-failure" && r.HostConfig.RestartPolicy.MaximumRetryCount > 0 {
		c.RestartPolicy += ":" + strconv.Itoa(r.HostConfig.RestartPolicy.MaximumRetryCount)
	}
	hc := r.HostConfig
	switch {
	case hc.NanoCPUs > 0:
		v := float64(hc.NanoCPUs) / 1e9
		c.CPULimit = &v
	case hc.CPUQuota > 0 && hc.CPUPeriod > 0:
		v := float64(hc.CPUQuota) / float64(hc.CPUPeriod)
		c.CPULimit = &v
	}
	if hc.Memory > 0 {
		m := hc.Memory
		c.MemoryLimit = &m
	}
	for _, p := range sortedKeys(r.NetworkSettings.Ports) {
		bindings := r.NetworkSettings.Ports[p]
		if len(bindings) == 0 {
			c.Ports = append(c.Ports, docker.Port{Container: p})
		}
		for _, b := range bindings {
			c.Ports = append(c.Ports, docker.Port{
				Container: p,
				HostIP:    b.HostIP,
				HostPort:  b.HostPort,
			})
		}
	}
	for _, n := range sortedKeys(r.NetworkSettings.Networks) {
		c.Networks = append(c.Networks, docker.Network{
			Name:      n,
			IPAddress: r.NetworkSettings.Networks[n].IPAddress,
		})
	}
	for _, m := range r.Mounts {
		src := m.Source
		if m.Type == "volume" && m.Name != "" {
			src = m.Name
		}
		c.Mounts = append(c.Mounts, docker.Mount{
			Type:        m.Type,
			Source:      src,
			Destination: m.Destination,
			ReadOnly:    !m.RW,
		})
	}
	return c
}

// statsJSON is the subset decoded from GET /containers/{id}/stats.
type statsJSON struct {
	Read      time.Time `json:"read"`
	PidsStats struct {
		Current *int64 `json:"current"`
	} `json:"pids_stats"`
	CPUStats struct {
		CPUUsage struct {
			TotalUsage *int64 `json:"total_usage"`
		} `json:"cpu_usage"`
		OnlineCPUs int `json:"online_cpus"`
	} `json:"cpu_stats"`
	MemoryStats struct {
		Usage *uint64           `json:"usage"`
		Limit *uint64           `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
	Networks map[string]struct {
		RxBytes int64 `json:"rx_bytes"`
		TxBytes int64 `json:"tx_bytes"`
	} `json:"networks"`
	BlkioStats struct {
		IoServiceBytesRecursive []struct {
			Op    string `json:"op"`
			Value int64  `json:"value"`
		} `json:"io_service_bytes_recursive"`
	} `json:"blkio_stats"`
}

func (r statsJSON) stats(hostCPUs int) (docker.Stats, bool) {
	if r.Read.Year() < 2000 {
		return docker.Stats{}, false // not running anymore (zero read time)
	}
	s := docker.Stats{
		ReadAt:     r.Read.UTC(),
		CPUTotalNS: r.CPUStats.CPUUsage.TotalUsage,
		OnlineCPUs: r.CPUStats.OnlineCPUs,
		PIDs:       r.PidsStats.Current,
	}
	if s.OnlineCPUs == 0 {
		s.OnlineCPUs = hostCPUs
	}
	if m := r.MemoryStats; m.Usage != nil {
		used := int64(docker.MemoryUsed(*m.Usage, m.Stats)) //nolint:gosec // memory sizes fit in int64
		s.MemUsed = &used
		if m.Limit != nil && *m.Limit < 1<<63 {
			l := int64(*m.Limit)
			s.MemLimit = &l
		}
	}
	if r.Networks != nil {
		var rx, tx int64
		for _, n := range r.Networks {
			rx, tx = rx+n.RxBytes, tx+n.TxBytes
		}
		s.NetRx, s.NetTx = &rx, &tx
	}
	if ops := r.BlkioStats.IoServiceBytesRecursive; len(ops) > 0 {
		var rd, wr int64
		for _, op := range ops {
			switch strings.ToLower(op.Op) {
			case "read":
				rd += op.Value
			case "write":
				wr += op.Value
			}
		}
		s.BlkRead, s.BlkWrite = &rd, &wr
	}
	return s, true
}

// dockerTime parses a Docker timestamp at the precision PostgreSQL keeps
// (microseconds). Docker reports nanoseconds: kept as they are, a start
// time would never equal its stored copy, and every poll would take a
// running container for a restarted one.
func dockerTime(s string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() < 2000 { // Docker reports 0001-01-01 for "never"
		return nil
	}
	t = t.UTC().Truncate(time.Microsecond)
	return &t
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// stdioConn is a net.Conn over an SSH session running dial-stdio.
// Deadlines are not supported: cancellation closes the session (HTTP
// transport) or the whole SSH connection (context of the collection).
type stdioConn struct {
	sess *ssh.Session
	r    io.Reader
	w    io.WriteCloser
}

func dialStdio(cl *ssh.Client) (net.Conn, error) {
	sess, err := cl.NewSession()
	if err != nil {
		return nil, err
	}
	w, err := sess.StdinPipe()
	if err == nil {
		var r io.Reader
		if r, err = sess.StdoutPipe(); err == nil {
			if err = sess.Start(dockerDialStdio); err == nil {
				return &stdioConn{
					sess: sess,
					r:    r,
					w:    w,
				}, nil
			}
		}
	}
	_ = sess.Close() // already failing
	return nil, fmt.Errorf("start docker dial-stdio: %w", err)
}

func (c *stdioConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *stdioConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *stdioConn) Close() error {
	_ = c.w.Close() // closing stdin ends dial-stdio; the session close below is what matters
	return c.sess.Close()
}
func (c *stdioConn) LocalAddr() net.Addr              { return stdioAddr{} }
func (c *stdioConn) RemoteAddr() net.Addr             { return stdioAddr{} }
func (c *stdioConn) SetDeadline(time.Time) error      { return nil }
func (c *stdioConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stdioConn) SetWriteDeadline(time.Time) error { return nil }

type stdioAddr struct{}

func (stdioAddr) Network() string { return "docker-stdio" }
func (stdioAddr) String() string  { return "docker" }
