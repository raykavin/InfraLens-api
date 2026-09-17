package monitoring

import (
	"testing"
	"time"
)

func TestComputeAvailability(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	interval := time.Minute
	var attempts []time.Time
	// Monitored during the first 30 minutes only (collector then stopped).
	for i := 0; i < 30; i++ {
		attempts = append(attempts, from.Add(time.Duration(i)*time.Minute))
	}
	// 10-minute incident, partly after monitoring stopped.
	outages := []Span{{from.Add(25 * time.Minute), from.Add(35 * time.Minute)}}

	rep := ComputeAvailability(from, to, attempts, interval, outages)

	// Coverage: last attempt at 29m covers until 30m30s.
	if rep.MonitoredSeconds != 30*60+30 {
		t.Fatalf("monitored %d", rep.MonitoredSeconds)
	}
	// Down only while monitored: 25m..30m30s.
	if rep.DownSeconds != 5*60+30 {
		t.Fatalf("down %d", rep.DownSeconds)
	}
	if rep.UnmonitoredSeconds != 3600-rep.MonitoredSeconds {
		t.Fatalf("unmonitored %d", rep.UnmonitoredSeconds)
	}
	if rep.AvailabilityPercent == nil || *rep.AvailabilityPercent != 81.97 {
		t.Fatalf("availability %v", deref(rep.AvailabilityPercent))
	}
}

func TestComputeAvailability_NothingMonitored(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rep := ComputeAvailability(from, from.Add(time.Hour), nil, time.Minute, nil)
	if rep.AvailabilityPercent != nil || rep.UnmonitoredSeconds != 3600 {
		t.Fatalf("got %+v", rep)
	}
}
