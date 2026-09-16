package monitoring

import (
	"maps"
	"slices"
	"strings"
)

// CPUPercent computes CPU usage between two /proc/stat samples. It returns
// nil when there is no previous sample, when the host rebooted in between
// (boot time changed or counters went backwards) or when no time elapsed:
// the first reading after a start or reboot is "unavailable", never 0.
func CPUPercent(prev *CPUCounters, prevBoot *int64, cur CPUCounters, curBoot *int64) *float64 {
	if prev == nil {
		return nil
	}
	if prevBoot != nil && curBoot != nil && *prevBoot != *curBoot {
		return nil
	}
	if cur.Total <= prev.Total || cur.Idle < prev.Idle {
		return nil
	}
	dTotal := cur.Total - prev.Total
	dIdle := cur.Idle - prev.Idle
	if dIdle > dTotal {
		return nil
	}
	return Ptr(round2(float64(dTotal-dIdle) / float64(dTotal) * 100))
}

// MemoryUsage returns used bytes (Total - MemAvailable) and the percentage.
func MemoryUsage(m Memory) (used int64, percent *float64) {
	if m.Total <= 0 {
		return 0, nil
	}
	used = max(m.Total-m.Available, 0)
	return used, Ptr(round2(float64(used) / float64(m.Total) * 100))
}

// SwapUsage returns used swap bytes and percentage; the percentage is nil
// when the host has no swap.
func SwapUsage(s Swap) (used int64, percent *float64) {
	used = max(s.Total-s.Free, 0)
	if s.Total <= 0 {
		return used, nil
	}
	return used, Ptr(round2(float64(used) / float64(s.Total) * 100))
}

// DiskPercent mirrors df's "Capacity": used / (used + available), which
// excludes blocks reserved for root.
func DiskPercent(f Filesystem) float64 {
	den := f.UsedBytes + f.AvailBytes
	if den <= 0 {
		return 0
	}
	return round2(float64(f.UsedBytes) / float64(den) * 100)
}

// InodePercent returns inode usage, nil when the filesystem has no inode
// accounting (df prints "-" or 0 inodes).
func InodePercent(f Filesystem) *float64 {
	if f.InodesTotal == nil || f.InodesUsed == nil || *f.InodesTotal <= 0 {
		return nil
	}
	return Ptr(round2(float64(*f.InodesUsed) / float64(*f.InodesTotal) * 100))
}

// FilterFilesystems drops excluded types and mount prefixes, and
// duplicate mount points (bind mounts reported twice).
func FilterFilesystems(in []Filesystem, excludeTypes, excludePrefixes []string) []Filesystem {
	out := make([]Filesystem, 0, len(in))
	seen := map[string]bool{}
	for _, f := range in {
		if slices.Contains(excludeTypes, f.FSType) || seen[f.MountPoint] {
			continue
		}
		if slices.ContainsFunc(excludePrefixes, func(p string) bool {
			return f.MountPoint == p || strings.HasPrefix(f.MountPoint, strings.TrimSuffix(p, "/")+"/")
		}) {
			continue
		}
		seen[f.MountPoint] = true
		out = append(out, f)
	}
	return out
}

// Ptr returns a pointer to v.
func Ptr[T any](v T) *T { return &v }

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

// IowaitPercent is the share of CPU time spent waiting for I/O between
// two samples, with the same unavailability rules as CPUPercent.
func IowaitPercent(prev *CPUCounters, prevBoot *int64, cur CPUCounters, curBoot *int64) *float64 {
	if prev == nil || (prevBoot != nil && curBoot != nil && *prevBoot != *curBoot) {
		return nil
	}
	if cur.Total <= prev.Total || cur.Iowait < prev.Iowait {
		return nil
	}
	return Ptr(round2(float64(cur.Iowait-prev.Iowait) / float64(cur.Total-prev.Total) * 100))
}

// IOBaseline is the previous reading of the disk and network counters,
// kept between collections to turn them into rates.
type IOBaseline struct {
	Uptime     float64                 `json:"uptime"`
	BootTime   *int64                  `json:"boot,omitempty"`
	Disks      map[string]DiskCounters `json:"disks,omitempty"`
	Interfaces map[string]NetCounters  `json:"ifaces,omitempty"`
}

// DiskRate is the I/O of one disk between two readings. Nil rates are
// unavailable (first reading, reboot or counter reset), never 0.
type DiskRate struct {
	Device                    string
	ReadRate, WriteRate       *float64 // bytes/s
	ReadOpsRate, WriteOpsRate *float64 // operations/s
}

// NetRate is the traffic of one interface between two readings. Errors
// and drops are counts in the interval, nil when unavailable.
type NetRate struct {
	Interface          string
	RxRate, TxRate     *float64 // bytes/s
	RxErrors, TxErrors *int64
	RxDrops, TxDrops   *int64
}

// IORates turns the counters of a snapshot into rates against the
// previous baseline, using the host's uptime as the elapsed time (immune
// to SSH latency). It returns the rates and the next baseline.
func IORates(prev *IOBaseline, s Snapshot) ([]DiskRate, []NetRate, *IOBaseline) {
	if s.Uptime == nil {
		return nil, nil, prev
	}
	next := &IOBaseline{
		Uptime:     *s.Uptime,
		BootTime:   s.BootTime,
		Disks:      s.Disks,
		Interfaces: s.Interfaces,
	}
	elapsed := 0.0
	if prev != nil && (prev.BootTime == nil || s.BootTime == nil || *prev.BootTime == *s.BootTime) {
		elapsed = *s.Uptime - prev.Uptime
	}
	var disks []DiskRate
	for _, name := range slices.Sorted(maps.Keys(s.Disks)) {
		cur := s.Disks[name]
		d := DiskRate{Device: name}
		if p, ok := baseline(prev, elapsed, func(b *IOBaseline) (DiskCounters, bool) { c, ok := b.Disks[name]; return c, ok }); ok {
			d.ReadRate, d.WriteRate = rate(p.ReadBytes, cur.ReadBytes, elapsed), rate(p.WriteBytes, cur.WriteBytes, elapsed)
			d.ReadOpsRate, d.WriteOpsRate = rate(p.ReadOps, cur.ReadOps, elapsed), rate(p.WriteOps, cur.WriteOps, elapsed)
		}
		disks = append(disks, d)
	}
	var nets []NetRate
	for _, name := range slices.Sorted(maps.Keys(s.Interfaces)) {
		cur := s.Interfaces[name]
		n := NetRate{Interface: name}
		if p, ok := baseline(prev, elapsed, func(b *IOBaseline) (NetCounters, bool) { c, ok := b.Interfaces[name]; return c, ok }); ok {
			n.RxRate, n.TxRate = rate(p.RxBytes, cur.RxBytes, elapsed), rate(p.TxBytes, cur.TxBytes, elapsed)
			n.RxErrors, n.TxErrors = delta(p.RxErrors, cur.RxErrors), delta(p.TxErrors, cur.TxErrors)
			n.RxDrops, n.TxDrops = delta(p.RxDrops, cur.RxDrops), delta(p.TxDrops, cur.TxDrops)
		}
		nets = append(nets, n)
	}
	return disks, nets, next
}

func baseline[T any](prev *IOBaseline, elapsed float64, get func(*IOBaseline) (T, bool)) (T, bool) {
	var zero T
	if prev == nil || elapsed <= 0 {
		return zero, false
	}
	return get(prev)
}

func rate(prev, cur uint64, elapsed float64) *float64 {
	if cur < prev || elapsed <= 0 {
		return nil // counter reset or wrap: no invented rate
	}
	return Ptr(round2(float64(cur-prev) / elapsed))
}

func delta(prev, cur uint64) *int64 {
	if cur < prev {
		return nil
	}
	return Ptr(int64(cur - prev))
}
