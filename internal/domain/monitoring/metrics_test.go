package monitoring

import (
	"testing"
)

func TestCPUPercent(t *testing.T) {
	boot := Ptr(int64(1000))
	otherBoot := Ptr(int64(2000))
	prev := &CPUCounters{
		Total: 1000,
		Idle:  800,
	}
	tests := []struct {
		name     string
		prev     *CPUCounters
		prevBoot *int64
		cur      CPUCounters
		curBoot  *int64
		want     *float64
	}{
		{"first reading is unavailable", nil, nil, CPUCounters{
			Total: 1000,
			Idle:  800,
		}, boot, nil},
		{"delta between samples", prev, boot, CPUCounters{
			Total: 1200,
			Idle:  900,
		}, boot, Ptr(50.0)},
		{"reboot detected by boot time", prev, boot, CPUCounters{
			Total: 1200,
			Idle:  900,
		}, otherBoot, nil},
		{"counters went backwards", prev, nil, CPUCounters{
			Total: 500,
			Idle:  100,
		}, nil, nil},
		{"no elapsed jiffies", prev, boot, CPUCounters{
			Total: 1000,
			Idle:  800,
		}, boot, nil},
		{"fully idle", prev, boot, CPUCounters{
			Total: 1100,
			Idle:  900,
		}, boot, Ptr(0.0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CPUPercent(tt.prev, tt.prevBoot, tt.cur, tt.curBoot)
			if (got == nil) != (tt.want == nil) || (got != nil && *got != *tt.want) {
				t.Fatalf("got %v, want %v", deref(got), deref(tt.want))
			}
		})
	}
}

func TestMemoryUsage_UsesMemAvailable(t *testing.T) {
	used, pct := MemoryUsage(Memory{
		Total:     8000,
		Available: 6000,
	})
	if used != 2000 || pct == nil || *pct != 25 {
		t.Fatalf("got used=%d pct=%v", used, deref(pct))
	}
	if _, pct := MemoryUsage(Memory{}); pct != nil {
		t.Fatal("zero total must be unavailable")
	}
}

func TestSwapUsage_NoSwapIsUnavailable(t *testing.T) {
	if _, pct := SwapUsage(Swap{}); pct != nil {
		t.Fatal("expected nil percent without swap")
	}
	used, pct := SwapUsage(Swap{
		Total: 400,
		Free:  100,
	})
	if used != 300 || *pct != 75 {
		t.Fatalf("got %d %v", used, *pct)
	}
}

func TestDiskAndInodePercent(t *testing.T) {
	f := Filesystem{
		UsedBytes:   90,
		AvailBytes:  10,
		InodesTotal: Ptr(int64(200)),
		InodesUsed:  Ptr(int64(50)),
	}
	if got := DiskPercent(f); got != 90 {
		t.Fatalf("disk %v", got)
	}
	if got := InodePercent(f); got == nil || *got != 25 {
		t.Fatalf("inodes %v", deref(got))
	}
	if InodePercent(Filesystem{}) != nil {
		t.Fatal("missing inode data must be unavailable")
	}
}

func TestFilterFilesystems(t *testing.T) {
	in := []Filesystem{
		{
			MountPoint: "/",
			FSType:     "ext4",
		},
		{
			MountPoint: "/run",
			FSType:     "tmpfs",
		},
		{
			MountPoint: "/sys/fs/cgroup",
			FSType:     "cgroup2",
		},
		{
			MountPoint: "/system",
			FSType:     "ext4",
		}, // shares a prefix string, not a path
		{
			MountPoint: "/",
			FSType:     "ext4",
		}, // duplicate
	}
	got := FilterFilesystems(in, []string{"tmpfs"}, []string{"/sys", "/proc"})
	if len(got) != 2 || got[0].MountPoint != "/" || got[1].MountPoint != "/system" {
		t.Fatalf("got %+v", got)
	}
}

func deref(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}
