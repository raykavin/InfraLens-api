package sshclient

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/raykavin/infra-lens/internal/domain/monitoring"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

// collectScript is the only command the collector runs. It is a constant:
// nothing from the database or the user is interpolated into it. It reads
// /proc, /sys/block, /etc/os-release, uname and df, needs no root and no agent, and
// marks each section so a missing tool only removes its own section.
const collectScript = `export LC_ALL=C
t=""; command -v timeout >/dev/null 2>&1 && t="timeout 10"
echo "@@stat"; grep -E '^(cpu[0-9]* |btime )' /proc/stat 2>/dev/null
echo "@@loadavg"; cat /proc/loadavg 2>/dev/null
echo "@@meminfo"; cat /proc/meminfo 2>/dev/null
echo "@@uptime"; cat /proc/uptime 2>/dev/null
echo "@@os"; cat /etc/os-release 2>/dev/null
echo "@@hostname"; cat /proc/sys/kernel/hostname 2>/dev/null
echo "@@kernel"; uname -r 2>/dev/null
echo "@@arch"; uname -m 2>/dev/null
echo "@@df"; $t df -P -T -k 2>/dev/null
echo "@@dfi"; $t df -P -i 2>/dev/null
echo "@@blockdev"; for d in /sys/block/*; do [ -e "$d/device" ] && echo "${d##*/}"; done 2>/dev/null
echo "@@diskstats"; cat /proc/diskstats 2>/dev/null
echo "@@netdev"; cat /proc/net/dev 2>/dev/null
echo "@@end"
`

const maxOutput = 1 << 20

var _ port.MetricsCollector = (*Client)(nil)

// Collect runs the collection script and parses its output.
func (c *Client) Collect(ctx context.Context, t port.SSHTarget, auth port.SSHAuth) (monitoring.Snapshot, error) {
	cl, err := c.dial(ctx, t, auth)
	if err != nil {
		return monitoring.Snapshot{}, err
	}
	defer func() { _ = cl.Close() }() // best effort; the result is already read
	out, err := c.run(ctx, cl, collectScript, maxOutput)
	if err != nil && len(out) == 0 {
		return monitoring.Snapshot{}, err
	}
	snap := ParseSnapshot(out)
	if err != nil {
		// Interrupted mid-way: keep what was read, flagged as partial.
		snap.Missing = append(snap.Missing, "complete_output")
	}
	if snap.Empty() {
		return snap, &port.SSHError{
			Category: vo.ErrParse,
			Err:      errors.New("no metric could be parsed"),
		}
	}
	return snap, nil
}

// ParseSnapshot interprets the sections printed by collectScript.
func ParseSnapshot(out []byte) monitoring.Snapshot {
	sec := splitSections(out)
	var s monitoring.Snapshot
	var missing []string

	if cpu, count, boot, ok := parseStat(sec["stat"]); ok {
		s.CPU, s.CPUCount, s.BootTime = &cpu, &count, boot
	} else {
		missing = append(missing, monitoring.GroupCPU)
	}
	if l, ok := parseLoad(sec["loadavg"]); ok {
		s.Load = &l
	} else {
		missing = append(missing, monitoring.GroupLoad)
	}
	if mem, swap, ok := parseMeminfo(sec["meminfo"]); ok {
		s.Memory, s.Swap = &mem, swap
		if swap == nil {
			missing = append(missing, monitoring.GroupSwap)
		}
	} else {
		missing = append(missing, monitoring.GroupMemory, monitoring.GroupSwap)
	}
	if up, ok := parseUptime(sec["uptime"]); ok {
		whole := int64(up)
		s.UptimeSeconds, s.Uptime = &whole, &up
	} else {
		missing = append(missing, monitoring.GroupUptime)
	}
	s.System = monitoring.SystemInfo{
		Hostname:     firstLine(sec["hostname"]),
		OSName:       parseOSRelease(sec["os"]),
		Kernel:       firstLine(sec["kernel"]),
		Architecture: firstLine(sec["arch"]),
	}
	if s.System.Hostname == "" && s.System.Kernel == "" {
		missing = append(missing, monitoring.GroupSystem)
	}
	fs := parseDF(sec["df"])
	if len(fs) == 0 {
		missing = append(missing, monitoring.GroupFilesystems)
	} else if applyInodes(fs, parseDFI(sec["dfi"])) == 0 {
		missing = append(missing, monitoring.GroupInodes)
	}
	s.Filesystems = fs
	if s.Disks = parseDiskstats(sec["diskstats"], sec["blockdev"]); s.Disks == nil {
		missing = append(missing, monitoring.GroupDiskIO)
	}
	if s.Interfaces = parseNetDev(sec["netdev"]); s.Interfaces == nil {
		missing = append(missing, monitoring.GroupNetwork)
	}
	if _, ok := sec["end"]; !ok {
		missing = append(missing, "complete_output")
	}
	s.Missing = missing
	return s
}

func splitSections(out []byte) map[string][]string {
	sec := map[string][]string{}
	cur := ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), maxOutput)
	for sc.Scan() {
		line := sc.Text()
		if name, ok := strings.CutPrefix(line, "@@"); ok {
			cur = name
			sec[cur] = []string{}
			continue
		}
		if cur != "" {
			sec[cur] = append(sec[cur], line)
		}
	}
	return sec
}

func parseStat(lines []string) (monitoring.CPUCounters, int, *int64, bool) {
	var cpu monitoring.CPUCounters
	var found bool
	var count int
	var boot *int64
	for _, l := range lines {
		f := strings.Fields(l)
		switch {
		case len(f) >= 5 && f[0] == "cpu":
			// user nice system idle iowait irq softirq steal; guest time is
			// already included in user/nice.
			var vals [8]uint64
			for i := 1; i < len(f) && i <= 8; i++ {
				v, err := strconv.ParseUint(f[i], 10, 64)
				if err != nil {
					return cpu, 0, nil, false
				}
				vals[i-1] = v
			}
			for _, v := range vals {
				cpu.Total += v
			}
			cpu.Idle = vals[3] + vals[4]
			cpu.Iowait = vals[4]
			found = true
		case len(f) > 1 && strings.HasPrefix(f[0], "cpu"):
			count++
		case len(f) == 2 && f[0] == "btime":
			if v, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				boot = &v
			}
		}
	}
	return cpu, count, boot, found && count > 0
}

func parseLoad(lines []string) ([3]float64, bool) {
	var l [3]float64
	f := strings.Fields(firstLine(lines))
	if len(f) < 3 {
		return l, false
	}
	for i := range 3 {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil {
			return l, false
		}
		l[i] = v
	}
	return l, true
}

func parseMeminfo(lines []string) (monitoring.Memory, *monitoring.Swap, bool) {
	kv := map[string]int64{}
	for _, l := range lines {
		name, rest, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		if v, err := strconv.ParseInt(f[0], 10, 64); err == nil {
			kv[name] = v * 1024 // values are in kB
		}
	}
	total, ok := kv["MemTotal"]
	if !ok || total <= 0 {
		return monitoring.Memory{}, nil, false
	}
	mem := monitoring.Memory{Total: total}
	if avail, ok := kv["MemAvailable"]; ok {
		mem.Available = avail
	} else {
		// Kernels before 3.14 lack MemAvailable.
		mem.Available = kv["MemFree"] + kv["Buffers"] + kv["Cached"]
		mem.Estimated = true
	}
	var swap *monitoring.Swap
	if st, ok := kv["SwapTotal"]; ok {
		swap = &monitoring.Swap{
			Total: st,
			Free:  kv["SwapFree"],
		}
	}
	return mem, swap, true
}

func parseUptime(lines []string) (float64, bool) {
	f := strings.Fields(firstLine(lines))
	if len(f) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// sectorSize is fixed at 512 bytes in /proc/diskstats, whatever the
// device's real sector size.
const sectorSize = 512

// parseDiskstats keeps only the whole physical disks listed in blockdev
// (/sys/block entries backed by a device): partitions, device-mapper, md
// and loop devices would count the same I/O more than once. Nil means
// the section could not be read.
func parseDiskstats(lines, blockdev []string) map[string]monitoring.DiskCounters {
	if len(lines) == 0 {
		return nil
	}
	physical := map[string]bool{}
	for _, l := range blockdev {
		if name := strings.TrimSpace(l); name != "" {
			physical[name] = true
		}
	}
	out := map[string]monitoring.DiskCounters{}
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 10 || !physical[f[2]] {
			continue
		}
		var v [7]uint64
		ok := true
		for i := range v {
			n, err := strconv.ParseUint(f[3+i], 10, 64)
			if err != nil {
				ok = false
				break
			}
			v[i] = n
		}
		if ok {
			// reads, merged, sectors read, ms, writes, merged, sectors written
			out[f[2]] = monitoring.DiskCounters{
				ReadOps:    v[0],
				ReadBytes:  v[2] * sectorSize,
				WriteOps:   v[4],
				WriteBytes: v[6] * sectorSize,
			}
		}
	}
	return out
}

// parseNetDev reads /proc/net/dev, skipping loopback and container veth
// pairs (their traffic is already counted on the host side).
func parseNetDev(lines []string) map[string]monitoring.NetCounters {
	if len(lines) == 0 {
		return nil
	}
	out := map[string]monitoring.NetCounters{}
	for _, l := range lines {
		name, rest, ok := strings.Cut(l, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "lo" || strings.HasPrefix(name, "veth") {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 12 {
			continue
		}
		var v [12]uint64
		valid := true
		for i := range v {
			n, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil {
				valid = false
				break
			}
			v[i] = n
		}
		if valid {
			// rx: bytes packets errs drop fifo frame compressed multicast; tx: bytes packets errs drop
			out[name] = monitoring.NetCounters{
				RxBytes:  v[0],
				RxErrors: v[2],
				RxDrops:  v[3],
				TxBytes:  v[8],
				TxErrors: v[10],
				TxDrops:  v[11],
			}
		}
	}
	return out
}

func parseOSRelease(lines []string) string {
	vals := map[string]string{}
	for _, l := range lines {
		k, v, ok := strings.Cut(l, "=")
		if ok {
			vals[k] = strings.Trim(v, `"'`)
		}
	}
	if v := vals["PRETTY_NAME"]; v != "" {
		return v
	}
	return strings.TrimSpace(vals["NAME"] + " " + vals["VERSION_ID"])
}

// parseDF reads "df -P -T -k": device, type, size, used, avail, capacity,
// mount point (which may contain spaces).
func parseDF(lines []string) []monitoring.Filesystem {
	var out []monitoring.Filesystem
	for i, l := range lines {
		f := strings.Fields(l)
		if i == 0 || len(f) < 7 {
			continue
		}
		size, e1 := strconv.ParseInt(f[2], 10, 64)
		used, e2 := strconv.ParseInt(f[3], 10, 64)
		avail, e3 := strconv.ParseInt(f[4], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil {
			continue
		}
		out = append(out, monitoring.Filesystem{
			Device:     f[0],
			FSType:     f[1],
			MountPoint: strings.Join(f[6:], " "),
			SizeBytes:  size * 1024,
			UsedBytes:  used * 1024,
			AvailBytes: avail * 1024,
		})
	}
	return out
}

type inodeRow struct{ total, used, free *int64 }

// parseDFI reads "df -P -i": device, inodes, used, free, use%, mount.
func parseDFI(lines []string) map[string]inodeRow {
	out := map[string]inodeRow{}
	for i, l := range lines {
		f := strings.Fields(l)
		if i == 0 || len(f) < 6 {
			continue
		}
		out[strings.Join(f[5:], " ")] = inodeRow{num(f[1]), num(f[2]), num(f[3])}
	}
	return out
}

func applyInodes(fs []monitoring.Filesystem, rows map[string]inodeRow) int {
	n := 0
	for i := range fs {
		r, ok := rows[fs[i].MountPoint]
		if !ok {
			continue
		}
		n++
		if r.total != nil && *r.total > 0 {
			fs[i].InodesTotal, fs[i].InodesUsed, fs[i].InodesFree = r.total, r.used, r.free
		}
	}
	return n
}

func num(s string) *int64 {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil // "-" on filesystems without inode accounting
	}
	return &v
}

func firstLine(lines []string) string {
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}
