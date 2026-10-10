package docker

import (
	"strings"
	"time"
)

// Container states reported by Docker.
const (
	StateRunning    = "running"
	StateExited     = "exited"
	StateRestarting = "restarting"
	StatePaused     = "paused"
	StateCreated    = "created"
	StateDead       = "dead"
)

// Health states; HealthNone means the image has no health check.
const (
	HealthNone      = "none"
	HealthHealthy   = "healthy"
	HealthUnhealthy = "unhealthy"
	HealthStarting  = "starting"
)

// Daemon describes the Docker engine of a server.
type Daemon struct {
	Version     string
	APIVersion  string
	CPUs        int
	MemoryBytes int64
}

// Port is a published or exposed port.
type Port struct {
	Container string `json:"container"` // e.g. "80/tcp"
	HostIP    string `json:"host_ip,omitempty"`
	HostPort  string `json:"host_port,omitempty"`
}

// Network is a network the container is attached to.
type Network struct {
	Name      string `json:"name"`
	IPAddress string `json:"ip_address,omitempty"`
}

// Mount is a volume, bind or tmpfs mount.
type Mount struct {
	Type        string `json:"type"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination"`
	ReadOnly    bool   `json:"read_only"`
}

// Container is the allowlisted inspection of one container. Environment
// values and arbitrary labels are never part of it.
type Container struct {
	ID             string // full ID
	Name           string
	Image          string // reference as configured (repository[:tag])
	ImageID        string
	ComposeProject string
	ComposeService string
	ComposeNumber  string
	State          string
	Health         string
	CreatedAt      *time.Time
	StartedAt      *time.Time
	FinishedAt     *time.Time
	ExitCode       *int
	RestartCount   int
	RestartPolicy  string
	Ports          []Port
	Networks       []Network
	Mounts         []Mount
	// Explicit limits; nil means none (the host capacity applies).
	CPULimit    *float64 // in CPUs
	MemoryLimit *int64
}

// Stats is one raw stats read of a running container. Counters are
// cumulative since the container started; nil means not reported.
type Stats struct {
	ReadAt     time.Time
	CPUTotalNS *int64
	OnlineCPUs int
	// MemUsed excludes reclaimable page cache (see MemoryUsed).
	MemUsed *int64
	// MemLimit is the cgroup limit; equals the host memory when the
	// container has no explicit limit.
	MemLimit *int64
	NetRx    *int64
	NetTx    *int64
	BlkRead  *int64
	BlkWrite *int64
	PIDs     *int64
}

// Snapshot is the outcome of one Docker collection. Stats holds running
// containers only, by ID; a running container without an entry could not
// be measured in this collection.
type Snapshot struct {
	Daemon     Daemon
	Containers []Container
	Stats      map[string]Stats
}

// IdentityKey identifies a container across recreations: the Compose
// project/service/replica when the labels exist, the name otherwise.
func IdentityKey(c Container) string {
	if c.ComposeProject != "" && c.ComposeService != "" {
		n := c.ComposeNumber
		if n == "" {
			n = "1"
		}
		return "compose:" + c.ComposeProject + "/" + c.ComposeService + "/" + n
	}
	return "name:" + c.Name
}

// SplitImage splits an image reference into repository and tag. Digest
// references have no tag; a reference without tag means "latest".
func SplitImage(ref string) (repo, tag string) {
	if i := strings.Index(ref, "@"); i >= 0 {
		return ref[:i], ""
	}
	if ref == "" || strings.HasPrefix(ref, "sha256:") {
		return ref, "" // started from an image ID
	}
	slash := strings.LastIndex(ref, "/")
	if i := strings.LastIndex(ref, ":"); i > slash {
		return ref[:i], ref[i+1:]
	}
	return ref, "latest"
}

// MemoryUsed is the memory usage without reclaimable page cache, the same
// figure as `docker stats`: usage minus inactive_file (cgroup v2), or
// total_inactive_file / cache (cgroup v1).
func MemoryUsed(usage uint64, stats map[string]uint64) uint64 {
	var cache uint64
	switch {
	case stats["inactive_file"] > 0:
		cache = stats["inactive_file"]
	case stats["total_inactive_file"] > 0:
		cache = stats["total_inactive_file"]
	default:
		cache = stats["cache"]
	}
	if cache > usage {
		return 0
	}
	return usage - cache
}

// Counters is the baseline kept from the previous stats read.
type Counters struct {
	ReadAt     *time.Time
	StartedAt  *time.Time // StartedAt of the container at that read
	CPUTotalNS *int64
	NetRx      *int64
	NetTx      *int64
	BlkRead    *int64
	BlkWrite   *int64
}

// Metrics is what a running container used. Nil means unavailable: no
// baseline yet, counter reset or not reported. Never zero-filled.
type Metrics struct {
	// CPUPercent is relative to one CPU: 250 means two and a half CPUs.
	CPUPercent *float64
	// CPUCapacity is the CPUs the container may use: its explicit limit,
	// or the host CPUs.
	CPUCapacity  *float64
	MemUsed      *int64
	MemLimit     *int64
	MemPercent   *float64
	NetRxRate    *float64 // bytes/s
	NetTxRate    *float64
	BlkReadRate  *float64
	BlkWriteRate *float64
	PIDs         *int64
}

// unlimited is the threshold above which a reported memory limit means
// "no limit" (cgroup v1 reports a page-aligned max int64).
const unlimited = int64(1) << 62

// ComputeMetrics derives metrics from the current read and the previous
// counters. Rates use the elapsed time between the two daemon reads; they
// are dropped when the container restarted (StartedAt changed), when a
// counter went backwards or when there is no previous read.
func ComputeMetrics(prev Counters, cur Stats, c Container) Metrics {
	m := Metrics{
		MemUsed: cur.MemUsed,
		PIDs:    cur.PIDs,
	}
	if c.CPULimit != nil {
		m.CPUCapacity = c.CPULimit
	} else if cur.OnlineCPUs > 0 {
		m.CPUCapacity = f64(float64(cur.OnlineCPUs))
	}
	switch {
	case c.MemoryLimit != nil:
		m.MemLimit = c.MemoryLimit
	case cur.MemLimit != nil && *cur.MemLimit > 0 && *cur.MemLimit < unlimited:
		m.MemLimit = cur.MemLimit
	}
	if m.MemUsed != nil && m.MemLimit != nil && *m.MemLimit > 0 {
		m.MemPercent = f64(float64(*m.MemUsed) / float64(*m.MemLimit) * 100)
	}

	if prev.ReadAt == nil || !cur.ReadAt.After(*prev.ReadAt) || !sameTime(prev.StartedAt, c.StartedAt) {
		return m
	}
	dt := cur.ReadAt.Sub(*prev.ReadAt)
	if d, ok := delta(prev.CPUTotalNS, cur.CPUTotalNS); ok {
		m.CPUPercent = f64(float64(d) / float64(dt.Nanoseconds()) * 100)
	}
	rate := func(p, c *int64) *float64 {
		if d, ok := delta(p, c); ok {
			return f64(float64(d) / dt.Seconds())
		}
		return nil
	}
	m.NetRxRate, m.NetTxRate = rate(prev.NetRx, cur.NetRx), rate(prev.NetTx, cur.NetTx)
	m.BlkReadRate, m.BlkWriteRate = rate(prev.BlkRead, cur.BlkRead), rate(prev.BlkWrite, cur.BlkWrite)
	return m
}

// NormalizedCPU is the CPU usage relative to the container capacity
// (0-100), used by alerts.
func (m Metrics) NormalizedCPU() *float64 {
	if m.CPUPercent == nil || m.CPUCapacity == nil || *m.CPUCapacity <= 0 {
		return nil
	}
	return f64(*m.CPUPercent / *m.CPUCapacity)
}

func delta(prev, cur *int64) (int64, bool) {
	if prev == nil || cur == nil || *cur < *prev {
		return 0, false // counter reset
	}
	return *cur - *prev, true
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

func f64(v float64) *float64 { return &v }
