package eventbus

import (
	"testing"
	"time"

	"github.com/raykavin/infra-lens/internal/port"
)

func TestHub_SlowSubscriberNeverBlocksPublisher(t *testing.T) {
	h := New()
	slow := h.Subscribe()
	fast := h.Subscribe()
	defer slow.Close()

	done := make(chan struct{})
	go func() {
		for i := 0; i < Buffer*3; i++ {
			h.Publish(port.Event{Type: port.EventCollection})
			<-fast.C
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("publish blocked on a slow subscriber")
	}
	if len(slow.C) != Buffer {
		t.Fatalf("slow subscriber buffered %d", len(slow.C))
	}
	select {
	case <-slow.Lagged:
	default:
		t.Fatal("slow subscriber not told to resynchronize")
	}

	fast.Close()
	if h.Subscribers() != 1 {
		t.Fatalf("subscribers %d", h.Subscribers())
	}
}
