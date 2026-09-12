package sshclient

import (
	"os"
	"slices"
	"testing"

	"github.com/raykavin/infra-lens/internal/domain/monitoring"
)

func TestParseSnapshot_FullOutput(t *testing.T) {
	out, err := os.ReadFile("testdata/collect_output.txt")
	if err != nil {
		t.Fatal(err)
	}
	s := ParseSnapshot(out)

	if len(s.Missing) != 0 {
		t.Fatalf("unexpected missing groups: %v", s.Missing)
	}
	if s.CPU.Total != 10000 || s.CPU.Idle != 8200 || *s.CPUCount != 2 || *s.BootTime != 1767225600 {
		t.Fatalf("cpu %+v count=%d boot=%d", *s.CPU, *s.CPUCount, *s.BootTime)
	}
	if s.Load[0] != 0.52 || s.Load[2] != 0.31 {
		t.Fatalf("load %v", *s.Load)
	}
	if s.Memory.Total != 8000000*1024 || s.Memory.Available != 6000000*1024 || s.Memory.Estimated {
		t.Fatalf("memory %+v", *s.Memory)
	}
	if s.Swap.Total != 2000000*1024 || s.Swap.Free != 1500000*1024 {
		t.Fatalf("swap %+v", *s.Swap)
	}
	if *s.UptimeSeconds != 12345 || s.System.OSName != "Debian GNU/Linux 13 (trixie)" ||
		s.System.Hostname != "web-01" || s.System.Architecture != "x86_64" {
		t.Fatalf("system %+v uptime %d", s.System, *s.UptimeSeconds)
	}
	if len(s.Filesystems) != 3 {
		t.Fatalf("filesystems %+v", s.Filesystems)
	}
	root := s.Filesystems[0]
	if root.MountPoint != "/" || monitoring.DiskPercent(root) != 80 || *monitoring.InodePercent(root) != 25 {
		t.Fatalf("root %+v", root)
	}
	if len(s.Disks) != 2 || s.Disks["sda"] != (monitoring.DiskCounters{
		ReadOps:    1000,
		ReadBytes:  20000 * 512,
		WriteOps:   400,
		WriteBytes: 8000 * 512,
	}) {
		t.Fatalf("only whole physical disks expected, got %+v", s.Disks)
	}
	if len(s.Interfaces) != 1 || s.Interfaces["eth0"] != (monitoring.NetCounters{
		RxBytes:  9000000,
		RxErrors: 3,
		RxDrops:  5,
		TxBytes:  4000000,
		TxErrors: 1,
		TxDrops:  2,
	}) {
		t.Fatalf("lo and veth must be skipped, got %+v", s.Interfaces)
	}
	if *s.Uptime != 12345.67 || s.CPU.Iowait != 200 {
		t.Fatalf("uptime %v iowait %d", *s.Uptime, s.CPU.Iowait)
	}
	data := s.Filesystems[2]
	if data.MountPoint != "/mnt/my data" || data.InodesTotal != nil {
		t.Fatalf("mount with spaces or missing inodes mishandled: %+v", data)
	}
}

func TestParseSnapshot_PartialOutput(t *testing.T) {
	s := ParseSnapshot([]byte("@@loadavg\n1.0 2.0 3.0 1/1 1\n@@meminfo\nMemTotal: 1000 kB\n"))
	for _, g := range []string{monitoring.GroupCPU, monitoring.GroupFilesystems, monitoring.GroupSwap,
		monitoring.GroupDiskIO, monitoring.GroupNetwork, "complete_output"} {
		if !slices.Contains(s.Missing, g) {
			t.Errorf("expected %q in missing %v", g, s.Missing)
		}
	}
	if s.Load == nil || s.Memory == nil || !s.Memory.Estimated {
		t.Fatalf("parsed sections lost: %+v", s)
	}
	if s.Empty() {
		t.Fatal("partial snapshot reported as empty")
	}
}

func TestParseSnapshot_GarbageIsEmpty(t *testing.T) {
	if s := ParseSnapshot([]byte("bash: not found\n")); !s.Empty() {
		t.Fatalf("got %+v", s)
	}
}
