package monitoring

// CPUCounters are the aggregated jiffies of the "cpu" line of /proc/stat.
type CPUCounters struct {
	Total  uint64 // user+nice+system+idle+iowait+irq+softirq+steal
	Idle   uint64 // idle+iowait
	Iowait uint64
}

// DiskCounters are the cumulative I/O counters of one block device
// (/proc/diskstats), in bytes and completed operations.
type DiskCounters struct {
	ReadBytes  uint64 `json:"rb"`
	WriteBytes uint64 `json:"wb"`
	ReadOps    uint64 `json:"ro"`
	WriteOps   uint64 `json:"wo"`
}

// NetCounters are the cumulative counters of one network interface
// (/proc/net/dev).
type NetCounters struct {
	RxBytes  uint64 `json:"rb"`
	TxBytes  uint64 `json:"tb"`
	RxErrors uint64 `json:"re"`
	TxErrors uint64 `json:"te"`
	RxDrops  uint64 `json:"rd"`
	TxDrops  uint64 `json:"td"`
}

// Memory comes from /proc/meminfo, in bytes.
type Memory struct {
	Total     int64
	Available int64
	// Estimated is true on old kernels without MemAvailable, where
	// Available is approximated by MemFree+Buffers+Cached.
	Estimated bool
}

// Swap comes from /proc/meminfo, in bytes.
type Swap struct {
	Total int64
	Free  int64
}

// Filesystem is one mounted filesystem as reported by df.
type Filesystem struct {
	Device      string
	MountPoint  string
	FSType      string
	SizeBytes   int64
	UsedBytes   int64
	AvailBytes  int64
	InodesTotal *int64
	InodesUsed  *int64
	InodesFree  *int64
}

// SystemInfo identifies the host.
type SystemInfo struct {
	Hostname     string
	OSName       string
	Kernel       string
	Architecture string
}

// Snapshot is what one collection read from a server. Nil fields were not
// available; Missing names the metric groups that could not be read.
type Snapshot struct {
	CPU           *CPUCounters
	BootTime      *int64
	CPUCount      *int
	Load          *[3]float64
	Memory        *Memory
	Swap          *Swap
	Filesystems   []Filesystem
	System        SystemInfo
	UptimeSeconds *int64
	// Uptime is /proc/uptime with sub-second precision: the host's own
	// clock for the I/O counters read in the same command.
	Uptime *float64
	// Disks holds whole physical disks only (no partitions, device-mapper,
	// md or loop devices), so their rates never count the same I/O twice.
	Disks map[string]DiskCounters
	// Interfaces excludes loopback and container veth pairs.
	Interfaces map[string]NetCounters
	Missing    []string
}

// Metric group names used in Snapshot.Missing.
const (
	GroupCPU         = "cpu"
	GroupLoad        = "load"
	GroupMemory      = "memory"
	GroupSwap        = "swap"
	GroupFilesystems = "filesystems"
	GroupInodes      = "inodes"
	GroupSystem      = "system"
	GroupUptime      = "uptime"
	GroupDiskIO      = "disk_io"
	GroupNetwork     = "network"
)

// Empty reports whether nothing at all could be read.
func (s Snapshot) Empty() bool {
	return s.CPU == nil && s.Load == nil && s.Memory == nil && len(s.Filesystems) == 0 &&
		s.UptimeSeconds == nil && s.System == (SystemInfo{})
}
