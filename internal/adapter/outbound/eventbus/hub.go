package eventbus

import (
	"sync"

	"github.com/raykavin/infra-lens/internal/port"
)

// Buffer is the number of events queued per subscriber.
const Buffer = 64

// Hub implements port.EventPublisher.
type Hub struct {
	mu   sync.Mutex
	subs map[*Subscription]struct{}
}

// Subscription receives events until it is closed.
type Subscription struct {
	C chan port.Event
	// Lagged is signaled when events were dropped; the client must reload.
	Lagged chan struct{}
	hub    *Hub
}

// New returns an empty hub.
func New() *Hub { return &Hub{subs: map[*Subscription]struct{}{}} }

// Subscribe registers a new subscriber.
func (h *Hub) Subscribe() *Subscription {
	s := &Subscription{
		C:      make(chan port.Event, Buffer),
		Lagged: make(chan struct{}, 1),
		hub:    h,
	}
	h.mu.Lock()
	h.subs[s] = struct{}{}
	h.mu.Unlock()
	return s
}

// Close unregisters the subscriber.
func (s *Subscription) Close() {
	s.hub.mu.Lock()
	delete(s.hub.subs, s)
	s.hub.mu.Unlock()
}

// Subscribers returns the number of connected subscribers.
func (h *Hub) Subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

// Publish delivers e to every subscriber without blocking.
func (h *Hub) Publish(e port.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		select {
		case s.C <- e:
		default:
			select {
			case s.Lagged <- struct{}{}:
			default:
			}
		}
	}
}
