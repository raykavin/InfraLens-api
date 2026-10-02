package query

import (
	"context"
	"time"

	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
)

// TrendPoints is the number of buckets in a sparkline.
const TrendPoints = 30

// MaxTrendContainers caps one container trends request.
const MaxTrendContainers = 100

// Trends holds one gap-filled sparkline per server or container ID;
// buckets without samples keep nil values.
type Trends[P any] struct {
	From          time.Time    `json:"from"`
	To            time.Time    `json:"to"`
	BucketSeconds int64        `json:"bucket_seconds"`
	Series        map[uint][]P `json:"series"`
}

// trendWindow validates the window and returns TrendPoints buckets ending
// at the current bucket, each no smaller than the collection interval.
func (s *Service) trendWindow(minutes int, interval time.Duration) (time.Time, time.Time, time.Duration, error) {
	if minutes < 15 || minutes > 1440 {
		v := &errs.ValidationError{}
		v.Add("minutes", "must be between 15 and 1440")
		return time.Time{}, time.Time{}, 0, v
	}
	window := time.Duration(minutes) * time.Minute
	bucket := max((window / TrendPoints).Truncate(time.Second), interval, time.Second)
	to := s.Now().UTC().Truncate(bucket).Add(bucket)
	return to.Add(-bucket * TrendPoints), to, bucket, nil
}

// ServerTrends returns the CPU and memory sparkline of every server in
// one query, so the overview never asks per card.
func (s *Service) ServerTrends(ctx context.Context, minutes int) (*Trends[port.TrendPoint], error) {
	from, to, bucket, err := s.trendWindow(minutes, s.interval())
	if err != nil {
		return nil, err
	}
	rows, err := s.Collections.Trends(ctx, from, to, bucket)
	if err != nil {
		return nil, err
	}
	series := fillSeries(rows, from, to, bucket,
		func(p port.TrendPoint) (uint, time.Time) { return p.ServerID, p.Start },
		func(p *port.TrendPoint, t time.Time) { p.Start = t })
	return &Trends[port.TrendPoint]{
		From:          from,
		To:            to,
		BucketSeconds: int64(bucket / time.Second),
		Series:        series,
	}, nil
}

// ContainerTrends returns the CPU and memory sparkline of up to
// MaxTrendContainers containers.
func (s *Service) ContainerTrends(ctx context.Context, ids []uint, minutes int) (*Trends[port.ContainerTrendPoint], error) {
	if len(ids) > MaxTrendContainers {
		v := &errs.ValidationError{}
		v.Add("ids", "at most 100 containers per request")
		return nil, v
	}
	from, to, bucket, err := s.trendWindow(minutes, s.dockerInterval())
	if err != nil {
		return nil, err
	}
	rows, err := s.Containers.Trends(ctx, ids, from, to, bucket)
	if err != nil {
		return nil, err
	}
	series := fillSeries(rows, from, to, bucket,
		func(p port.ContainerTrendPoint) (uint, time.Time) { return p.ContainerID, p.Start },
		func(p *port.ContainerTrendPoint, t time.Time) { p.Start = t })
	return &Trends[port.ContainerTrendPoint]{
		From:          from,
		To:            to,
		BucketSeconds: int64(bucket / time.Second),
		Series:        series,
	}, nil
}

// fillSeries groups rows by owner and gap-fills each series over [from, to).
func fillSeries[P any](rows []P, from, to time.Time, bucket time.Duration,
	key func(P) (uint, time.Time), setStart func(*P, time.Time)) map[uint][]P {
	byOwner := map[uint]map[int64]P{}
	for _, r := range rows {
		id, t := key(r)
		if byOwner[id] == nil {
			byOwner[id] = map[int64]P{}
		}
		byOwner[id][t.Unix()] = r
	}
	starts := bucketStarts(from, to, bucket)
	out := make(map[uint][]P, len(byOwner))
	for id, m := range byOwner {
		series := make([]P, 0, len(starts))
		for _, t := range starts {
			p := m[t.Unix()]
			setStart(&p, t)
			series = append(series, p)
		}
		out[id] = series
	}
	return out
}
