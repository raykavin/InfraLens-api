package monitoring

import (
	"slices"
	"time"
)

// Span is a half-open time interval [Start, End).
type Span struct {
	Start time.Time
	End   time.Time
}

// AvailabilityReport summarizes a period. Methodology:
//
//   - Monitored time: each collection attempt at t covers
//     [t, t + 1.5 x interval), clipped to the period and merged. Time with no
//     attempt (monitoring disabled, server archived, collector stopped) is
//     unmonitored and counts neither as up nor as down.
//   - Down time: incident spans (first failure until end, or now) that fall
//     inside monitored time.
//   - Availability = (monitored - down) / monitored. It is nil when nothing
//     was monitored in the period.
type AvailabilityReport struct {
	PeriodSeconds       int64    `json:"period_seconds"`
	MonitoredSeconds    int64    `json:"monitored_seconds"`
	DownSeconds         int64    `json:"down_seconds"`
	UnmonitoredSeconds  int64    `json:"unmonitored_seconds"`
	AvailabilityPercent *float64 `json:"availability_percent"`
	CoveragePercent     float64  `json:"coverage_percent"`
}

// ComputeAvailability builds the report for [from, to).
func ComputeAvailability(from, to time.Time, attempts []time.Time, interval time.Duration, outages []Span) AvailabilityReport {
	period := to.Sub(from)
	rep := AvailabilityReport{PeriodSeconds: int64(period.Seconds())}
	if period <= 0 {
		return rep
	}
	cover := interval * 3 / 2
	monitored := make([]Span, 0, len(attempts))
	for _, t := range attempts {
		monitored = append(monitored, Span{t, t.Add(cover)})
	}
	monitored = clip(merge(monitored), from, to)
	down := intersect(clip(merge(outages), from, to), monitored)

	mon, dn := total(monitored), total(down)
	rep.MonitoredSeconds = int64(mon.Seconds())
	rep.DownSeconds = int64(dn.Seconds())
	rep.UnmonitoredSeconds = rep.PeriodSeconds - rep.MonitoredSeconds
	rep.CoveragePercent = round2(float64(mon) / float64(period) * 100)
	if mon > 0 {
		rep.AvailabilityPercent = Ptr(round2(float64(mon-dn) / float64(mon) * 100))
	}
	return rep
}

func merge(in []Span) []Span {
	s := slices.Clone(in)
	slices.SortFunc(s, func(a, b Span) int { return a.Start.Compare(b.Start) })
	var out []Span
	for _, sp := range s {
		if !sp.End.After(sp.Start) {
			continue
		}
		if n := len(out); n > 0 && !sp.Start.After(out[n-1].End) {
			if sp.End.After(out[n-1].End) {
				out[n-1].End = sp.End
			}
			continue
		}
		out = append(out, sp)
	}
	return out
}

func clip(in []Span, from, to time.Time) []Span {
	var out []Span
	for _, s := range in {
		if s.Start.Before(from) {
			s.Start = from
		}
		if s.End.After(to) {
			s.End = to
		}
		if s.End.After(s.Start) {
			out = append(out, s)
		}
	}
	return out
}

// intersect expects both inputs merged and sorted.
func intersect(a, b []Span) []Span {
	var out []Span
	for i, j := 0, 0; i < len(a) && j < len(b); {
		start, end := a[i].Start, a[i].End
		if b[j].Start.After(start) {
			start = b[j].Start
		}
		if b[j].End.Before(end) {
			end = b[j].End
		}
		if end.After(start) {
			out = append(out, Span{start, end})
		}
		if a[i].End.Before(b[j].End) {
			i++
		} else {
			j++
		}
	}
	return out
}

func total(in []Span) time.Duration {
	var d time.Duration
	for _, s := range in {
		d += s.End.Sub(s.Start)
	}
	return d
}
