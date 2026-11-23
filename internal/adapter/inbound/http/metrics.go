package http

import (
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/raykavin/infra-lens/internal/port"
)

// metricsMinutes is how much traffic RequestMetrics keeps: one bucket per
// minute, reused as the hour goes by.
const metricsMinutes = 60

// latencyBounds are the upper bounds of the latency histogram; a request
// slower than the last one falls in an extra bucket.
var latencyBounds = [...]time.Duration{
	5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond,
	100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond, time.Second,
	2500 * time.Millisecond, 5 * time.Second, 10 * time.Second,
}

// streamPath is the SSE route: a connection that lasts as long as the page,
// left out of the latency and volume of requests.
const streamPath = "/api/v1/events"

type minuteBucket struct {
	minute       int64 // Unix minute of the bucket; buckets of another minute are stale
	requests     int
	clientErrors int
	serverErrors int
	total        time.Duration
	max          time.Duration
	histogram    [len(latencyBounds) + 1]int
}

func (b *minuteBucket) add(o *minuteBucket) {
	b.requests += o.requests
	b.clientErrors += o.clientErrors
	b.serverErrors += o.serverErrors
	b.total += o.total
	b.max = max(b.max, o.max)
	for i, n := range o.histogram {
		b.histogram[i] += n
	}
}

// p95 is the upper bound of the histogram bucket holding the 95th
// percentile, never above the slowest request seen.
func (b *minuteBucket) p95() time.Duration {
	if b.requests == 0 {
		return 0
	}
	want := (b.requests*95 + 99) / 100 // ceil(0.95 n)
	seen := 0
	for i, n := range b.histogram {
		seen += n
		if seen >= want {
			if i < len(latencyBounds) {
				return min(latencyBounds[i], b.max)
			}
			break
		}
	}
	return b.max
}

func (b *minuteBucket) report(at time.Time) port.RequestMinute {
	m := port.RequestMinute{
		At:           at,
		Requests:     b.requests,
		ClientErrors: b.clientErrors,
		ServerErrors: b.serverErrors,
	}
	if b.requests > 0 {
		m.Average, m.P95 = b.total/time.Duration(b.requests), b.p95()
	}
	return m
}

// RequestMetrics counts the API requests in memory: volume, 4xx and 5xx,
// and latency, minute by minute for the last hour. It costs one lock and a
// few increments per request and nothing is kept on disk: the counts start
// over when the process restarts.
type RequestMetrics struct {
	now     func() time.Time
	since   time.Time
	mu      sync.Mutex
	buckets [metricsMinutes]minuteBucket
}

var _ port.RequestMetrics = (*RequestMetrics)(nil)

// NewRequestMetrics starts counting now.
func NewRequestMetrics(now func() time.Time) *RequestMetrics {
	return &RequestMetrics{
		now:   now,
		since: now(),
	}
}

// Middleware records each request once it is answered.
func (m *RequestMetrics) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := m.now()
		c.Next()
		if c.FullPath() == streamPath {
			return
		}
		m.Record(start, m.now().Sub(start), c.Writer.Status())
	}
}

// Record counts one request that started at start.
func (m *RequestMetrics) Record(start time.Time, took time.Duration, status int) {
	minute := start.Unix() / 60
	m.mu.Lock()
	defer m.mu.Unlock()
	b := &m.buckets[minute%metricsMinutes]
	if b.minute != minute {
		*b = minuteBucket{minute: minute}
	}
	b.requests++
	switch {
	case status >= 500:
		b.serverErrors++
	case status >= 400:
		b.clientErrors++
	}
	b.total += took
	b.max = max(b.max, took)
	i := 0
	for i < len(latencyBounds) && took > latencyBounds[i] {
		i++
	}
	b.histogram[i]++
}

// Snapshot returns the last hour minute by minute and the last window
// minutes as a whole.
func (m *RequestMetrics) Snapshot(now time.Time, window int) port.RequestStats {
	window = min(max(window, 1), metricsMinutes)
	current := now.Unix() / 60
	stats := port.RequestStats{
		Since:   m.since,
		Minutes: make([]port.RequestMinute, 0, metricsMinutes),
	}
	var sum minuteBucket
	m.mu.Lock()
	defer m.mu.Unlock()
	for minute := current - metricsMinutes + 1; minute <= current; minute++ {
		b := m.buckets[minute%metricsMinutes]
		if b.minute != minute {
			b = minuteBucket{}
		}
		stats.Minutes = append(stats.Minutes, b.report(time.Unix(minute*60, 0).UTC()))
		if minute > current-int64(window) {
			sum.add(&b)
		}
	}
	stats.Window = sum.report(time.Unix((current-int64(window)+1)*60, 0).UTC())
	return stats
}
