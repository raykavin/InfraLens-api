package monitoring

import (
	"context"
	"testing"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/postgres"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
)

// Disk and network counters become rates over the host's own uptime; the
// first reading stores samples without rates, never zeros.
func TestRecorder_HostIORatesAndSummary(t *testing.T) {
	env := newRecorderEnv(t)
	r := env.newRec()
	ctx := context.Background()
	io := func(cpuTotal, iowait uint64, uptime float64, read, rx uint64) dm.Snapshot {
		s := snapshot(cpuTotal, cpuTotal/2, 50)
		s.CPU.Iowait = iowait
		s.Uptime, s.UptimeSeconds = &uptime, dm.Ptr(int64(uptime))
		s.Disks = map[string]dm.DiskCounters{"sda": {
			ReadBytes:  read,
			WriteBytes: 0,
		}}
		s.Interfaces = map[string]dm.NetCounters{"eth0": {
			RxBytes:  rx,
			RxErrors: 1,
		}}
		return s
	}
	env.record(t, r, 0, io(1000, 100, 100, 0, 0), nil)
	repo := postgres.CollectionRepository{DB: env.db}
	disks, nets, err := repo.LatestIO(ctx, env.serverID)
	if err != nil {
		t.Fatal(err)
	}
	if len(disks) != 1 || disks[0].ReadRate != nil || len(nets) != 1 || nets[0].RxRate != nil {
		t.Fatalf("first reading must store samples without rates: %+v %+v", disks, nets)
	}

	env.record(t, r, 1, io(2000, 150, 160, 6000, 1200), nil)
	disks, nets, err = repo.LatestIO(ctx, env.serverID)
	if err != nil {
		t.Fatal(err)
	}
	if disks[0].ReadRate == nil || *disks[0].ReadRate != 100 || *nets[0].RxRate != 20 || *nets[0].RxErrors != 0 {
		t.Fatalf("rates over 60 s of uptime: %+v %+v", disks[0], nets[0])
	}
	st := env.status(t)
	if st.IowaitPercent == nil || *st.IowaitPercent != 5 || st.DiskMaxMount != "/" || st.MemTotalBytes == nil ||
		st.BootTime == nil || st.LastDurationMS == nil {
		t.Fatalf("status summary %+v", st)
	}

	hist, err := repo.DiskIOHistory(ctx, env.serverID, at(0), at(2), 60e9)
	if err != nil || len(hist) != 2 || hist[0].ReadAvg != nil || *hist[1].ReadAvg != 100 {
		t.Fatalf("disk history %+v %v", hist, err)
	}
	trends, err := repo.Trends(ctx, at(0), at(2), 60e9)
	if err != nil || len(trends) != 2 || trends[0].ServerID != env.serverID {
		t.Fatalf("trends %+v %v", trends, err)
	}
	reboots, err := repo.Reboots(ctx, env.serverID, at(-10), at(2))
	if err != nil || len(reboots) != 1 || !reboots[0].Equal(at(-2)) {
		t.Fatalf("one boot inside the window (uptime 100/160 s): %v %v", reboots, err)
	}
}
