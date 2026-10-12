package monitoring

import "testing"

func TestIowaitPercent(t *testing.T) {
	prev := &CPUCounters{
		Total:  1000,
		Idle:   600,
		Iowait: 100,
	}
	if got := IowaitPercent(prev, nil, CPUCounters{
		Total:  2000,
		Idle:   1200,
		Iowait: 150,
	}, nil); got == nil || *got != 5 {
		t.Fatalf("iowait %v, want 5", got)
	}
	boot1, boot2 := int64(1), int64(2)
	if IowaitPercent(prev, &boot1, CPUCounters{
		Total:  2000,
		Iowait: 150,
	}, &boot2) != nil {
		t.Fatal("reboot must give no value")
	}
	if IowaitPercent(nil, nil, CPUCounters{Total: 2000}, nil) != nil {
		t.Fatal("first reading must give no value")
	}
}

func TestIORates(t *testing.T) {
	up := func(v float64) *float64 { return &v }
	boot := int64(100)
	first := Snapshot{
		Uptime:   up(1000),
		BootTime: &boot,
		Disks: map[string]DiskCounters{"sda": {
			ReadBytes:  1000,
			WriteBytes: 0,
			ReadOps:    10,
		}},
		Interfaces: map[string]NetCounters{"eth0": {
			RxBytes:  500,
			RxErrors: 1,
		}},
	}
	disks, nets, base := IORates(nil, first)
	if len(disks) != 1 || disks[0].ReadRate != nil || nets[0].RxRate != nil || nets[0].RxErrors != nil {
		t.Fatalf("first reading must have no rates: %+v %+v", disks, nets)
	}

	second := Snapshot{
		Uptime:   up(1010),
		BootTime: &boot,
		Disks: map[string]DiskCounters{"sda": {
			ReadBytes:  11000,
			WriteBytes: 2000,
			ReadOps:    30,
		}, "sdb": {}},
		Interfaces: map[string]NetCounters{"eth0": {
			RxBytes:  100,
			RxErrors: 4,
		}},
	}
	disks, nets, base = IORates(base, second)
	if *disks[0].ReadRate != 1000 || *disks[0].WriteRate != 200 || *disks[0].ReadOpsRate != 2 {
		t.Fatalf("sda rates %+v", disks[0])
	}
	if disks[1].Device != "sdb" || disks[1].ReadRate != nil {
		t.Fatalf("new device must start without a rate: %+v", disks[1])
	}
	if nets[0].RxRate != nil || *nets[0].RxErrors != 3 {
		t.Fatalf("counter reset must give no rate, errors delta 3: %+v", nets[0])
	}

	newBoot := int64(200)
	disks, _, _ = IORates(base, Snapshot{
		Uptime:   up(5),
		BootTime: &newBoot,
		Disks:    map[string]DiskCounters{"sda": {ReadBytes: 99999}},
	})
	if disks[0].ReadRate != nil {
		t.Fatal("reboot must reset the baseline")
	}
}
