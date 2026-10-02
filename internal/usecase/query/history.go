package query

import (
	"context"
	"slices"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/errs"
	dm "github.com/raykavin/infra-lens/internal/domain/monitoring"
	"github.com/raykavin/infra-lens/internal/port"
)

// HistoryRequest selects a period of one server.
type HistoryRequest struct {
	ServerID  uint
	From, To  time.Time
	MaxPoints int
}

// History is the bucketed time series of a period. Buckets without a valid
// sample keep nil values: charts show them as gaps.
type History struct {
	From          time.Time               `json:"from"`
	To            time.Time               `json:"to"`
	BucketSeconds int64                   `json:"bucket_seconds"`
	Metrics       []port.MetricBucket     `json:"metrics"`
	Filesystems   []port.FilesystemBucket `json:"filesystems"`
	// Disks and Networks list only buckets with samples; missing buckets
	// are gaps.
	Disks        []port.DiskIOBucket   `json:"disks"`
	Networks     []port.NetBucket      `json:"networks"`
	Stats        port.MetricStats      `json:"stats"`
	Availability dm.AvailabilityReport `json:"availability"`
	// Incidents are the outages overlapping the period (end is the
	// current time for an open incident); Reboots are the boot times
	// inside it.
	Incidents []Outage    `json:"incidents"`
	Reboots   []time.Time `json:"reboots"`
}

// Outage is an incident span in a history period.
type Outage struct {
	ID    uint      `json:"id"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	Open  bool      `json:"open"`
}

// History returns metrics, filesystem usage, period stats and availability.
func (s *Service) History(ctx context.Context, req HistoryRequest) (*History, error) {
	from, to, bucket, err := s.period(req)
	if err != nil {
		return nil, err
	}
	if _, err := s.Servers.GetByID(ctx, req.ServerID); err != nil {
		return nil, err
	}
	metrics, err := s.Collections.History(ctx, req.ServerID, from, to, bucket)
	if err != nil {
		return nil, err
	}
	fs, err := s.Collections.FilesystemHistory(ctx, req.ServerID, from, to, bucket)
	if err != nil {
		return nil, err
	}
	stats, err := s.Collections.Stats(ctx, req.ServerID, from, to)
	if err != nil {
		return nil, err
	}
	attempts, err := s.Collections.AttemptTimes(ctx, req.ServerID, from, to)
	if err != nil {
		return nil, err
	}
	incidents, err := s.Incidents.Overlapping(ctx, req.ServerID, from, to)
	if err != nil {
		return nil, err
	}
	disks, err := s.Collections.DiskIOHistory(ctx, req.ServerID, from, to, bucket)
	if err != nil {
		return nil, err
	}
	nets, err := s.Collections.NetHistory(ctx, req.ServerID, from, to, bucket)
	if err != nil {
		return nil, err
	}
	reboots, err := s.Collections.Reboots(ctx, req.ServerID, from, to)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	outages := make([]dm.Span, 0, len(incidents))
	spans := make([]Outage, 0, len(incidents))
	for _, i := range incidents {
		end := i.FirstFailureAt.Add(i.Duration(now))
		outages = append(outages, dm.Span{
			Start: i.FirstFailureAt,
			End:   end,
		})
		spans = append(spans, Outage{
			ID:    i.ID,
			Start: i.FirstFailureAt,
			End:   end,
			Open:  i.EndedAt == nil,
		})
	}
	return &History{
		From:          from,
		To:            to,
		BucketSeconds: int64(bucket / time.Second),
		Metrics:       fillMetrics(metrics, from, to, bucket),
		Filesystems:   fillFilesystems(fs, from, to, bucket),
		Disks:         orEmpty(disks),
		Networks:      orEmpty(nets),
		Stats:         stats,
		Availability:  dm.ComputeAvailability(from, to, attempts, s.interval(), outages),
		Incidents:     spans,
		Reboots:       orEmpty(reboots),
	}, nil
}

// period validates the range and picks a whole-second bucket no smaller
// than the collection interval that keeps the series under MaxPoints.
func (s *Service) period(req HistoryRequest) (time.Time, time.Time, time.Duration, error) {
	from, to := req.From.UTC(), req.To.UTC()
	if now := s.Now(); to.After(now) {
		to = now
	}
	v := &errs.ValidationError{}
	switch {
	case !from.Before(to):
		v.Add("from", "must be before to (and not in the future)")
	case to.Sub(from) > MaxRange:
		v.Add("from", "the range cannot exceed 366 days")
	}
	if req.MaxPoints < 0 || req.MaxPoints > MaxPointsCap {
		v.Add("max_points", "must be between 1 and 1000")
	}
	if err := v.OrNil(); err != nil {
		return from, to, 0, err
	}
	points := req.MaxPoints
	if points == 0 {
		points = DefaultMaxPoints
	}
	span := to.Sub(from)
	bucket := (span + time.Duration(points) - 1) / time.Duration(points)
	// Round up to a whole second so the point cap still holds.
	if rem := bucket % time.Second; rem != 0 {
		bucket += time.Second - rem
	}
	return from, to, max(bucket, s.interval(), time.Second), nil
}

// bucketStarts lists the bucket starts of [from, to); the repository aligns
// buckets to from (date_bin origin).
func bucketStarts(from, to time.Time, bucket time.Duration) []time.Time {
	var out []time.Time
	for t := from; t.Before(to); t = t.Add(bucket) {
		out = append(out, t)
	}
	return out
}

func fillMetrics(rows []port.MetricBucket, from, to time.Time, bucket time.Duration) []port.MetricBucket {
	byStart := make(map[int64]port.MetricBucket, len(rows))
	for _, r := range rows {
		byStart[r.Start.Unix()] = r
	}
	starts := bucketStarts(from, to, bucket)
	out := make([]port.MetricBucket, 0, len(starts))
	for _, t := range starts {
		b := byStart[t.Unix()]
		b.Start = t
		out = append(out, b)
	}
	return out
}

func fillFilesystems(rows []port.FilesystemBucket, from, to time.Time, bucket time.Duration) []port.FilesystemBucket {
	type key struct {
		mount string
		start int64
	}
	var mounts []string
	byKey := make(map[key]port.FilesystemBucket, len(rows))
	for _, r := range rows {
		if !slices.Contains(mounts, r.MountPoint) {
			mounts = append(mounts, r.MountPoint)
		}
		byKey[key{r.MountPoint, r.Start.Unix()}] = r
	}
	starts := bucketStarts(from, to, bucket)
	out := make([]port.FilesystemBucket, 0, len(mounts)*len(starts))
	for _, m := range mounts {
		for _, t := range starts {
			b := byKey[key{m, t.Unix()}]
			b.MountPoint, b.Start = m, t
			out = append(out, b)
		}
	}
	return out
}

func orEmpty[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}
