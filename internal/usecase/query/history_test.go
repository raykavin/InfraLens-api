package query

import (
	"errors"
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/errs"
	ds "github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
)

var t0 = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

var everyMinute = ds.NewSnapshot(ds.Values{Monitoring: ds.Monitoring{CollectInterval: time.Minute}}, nil)

func TestPeriod_BucketRespectsIntervalAndPointCap(t *testing.T) {
	s := &Service{
		Settings: everyMinute,
		Now:      func() time.Time { return t0.Add(30 * 24 * time.Hour) },
	}
	cases := []struct {
		name   string
		rng    time.Duration
		points int
		want   time.Duration
	}{
		{"1h never below interval", time.Hour, 0, time.Minute},
		{"24h default 300 points", 24 * time.Hour, 0, 288 * time.Second},
		{"7d with 1000 points", 7 * 24 * time.Hour, 1000, 605 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, b, err := s.period(HistoryRequest{
				From:      t0,
				To:        t0.Add(tc.rng),
				MaxPoints: tc.points,
			})
			if err != nil || b != tc.want {
				t.Fatalf("bucket %s err %v, want %s", b, err, tc.want)
			}
			if n := len(bucketStarts(t0, t0.Add(tc.rng), b)); n > max(tc.points, DefaultMaxPoints) {
				t.Fatalf("%d points", n)
			}
		})
	}
}

func TestPeriod_RejectsInvalidRanges(t *testing.T) {
	s := &Service{
		Settings: everyMinute,
		Now:      func() time.Time { return t0.Add(time.Hour) },
	}
	for name, req := range map[string]HistoryRequest{
		"inverted": {
			From: t0,
			To:   t0.Add(-time.Hour),
		},
		"too long": {
			From: t0.Add(-400 * 24 * time.Hour),
			To:   t0,
		},
		"max points": {
			From:      t0,
			To:        t0.Add(30 * time.Minute),
			MaxPoints: 5000,
		},
		"future": {
			From: t0.Add(2 * time.Hour),
			To:   t0.Add(3 * time.Hour),
		},
	} {
		if _, _, _, err := s.period(req); !errors.Is(err, errs.ErrValidation) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

func TestFill_KeepsGapsAsNil(t *testing.T) {
	v := 42.0
	got := fillMetrics([]port.MetricBucket{{
		Start:    t0.Add(time.Minute),
		Attempts: 1,
		CPUAvg:   &v,
	}}, t0, t0.Add(3*time.Minute), time.Minute)
	if len(got) != 3 || got[0].CPUAvg != nil || got[1].CPUAvg == nil || got[2].CPUAvg != nil || got[2].Attempts != 0 {
		t.Fatalf("%+v", got)
	}
	fs := fillFilesystems([]port.FilesystemBucket{
		{
			MountPoint: "/",
			Start:      t0,
			UsedMax:    &v,
		},
		{
			MountPoint: "/data",
			Start:      t0.Add(2 * time.Minute),
			UsedMax:    &v,
		},
	}, t0, t0.Add(3*time.Minute), time.Minute)
	if len(fs) != 6 || fs[0].UsedMax == nil || fs[1].UsedMax != nil || fs[5].UsedMax == nil || fs[3].MountPoint != "/data" {
		t.Fatalf("%+v", fs)
	}
}

func TestFillSeries_GapsStayNil(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cpu := 40.0
	rows := []port.TrendPoint{{
		ServerID: 7,
		Start:    from.Add(time.Minute),
		CPU:      &cpu,
	}}
	got := fillSeries(rows, from, from.Add(3*time.Minute), time.Minute,
		func(p port.TrendPoint) (uint, time.Time) { return p.ServerID, p.Start },
		func(p *port.TrendPoint, t time.Time) { p.Start = t })
	s := got[7]
	if len(s) != 3 || s[0].CPU != nil || *s[1].CPU != 40 || s[2].CPU != nil || !s[2].Start.Equal(from.Add(2*time.Minute)) {
		t.Fatalf("series %+v", s)
	}
}
