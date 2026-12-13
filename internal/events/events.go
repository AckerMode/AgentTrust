package events

import (
	"sync"

	"github.com/agenttrust/agenttrust/internal/model"
)

// Hub fans out live scan events to SSE subscribers without holding unbounded history in RAM.
type Hub struct {
	mu   sync.RWMutex
	subs map[string]map[chan model.ScanEvent]struct{}
}

func NewHub() *Hub {
	return &Hub{subs: make(map[string]map[chan model.ScanEvent]struct{})}
}

// Subscribe registers a buffered channel for scanID and returns an unsubscribe closure.
func (h *Hub) Subscribe(scanID string) (<-chan model.ScanEvent, func()) {
	ch := make(chan model.ScanEvent, 32)
	h.mu.Lock()
	if h.subs[scanID] == nil {
		h.subs[scanID] = make(map[chan model.ScanEvent]struct{})
	}
	h.subs[scanID][ch] = struct{}{}
	h.mu.Unlock()

	return ch, func() {
		h.mu.Lock()
		if set := h.subs[scanID]; set != nil {
			delete(set, ch)
			if len(set) == 0 {
				delete(h.subs, scanID)
			}
		}
		h.mu.Unlock()
		close(ch)
	}
}

// Publish broadcasts an event non-blockingly to active listeners for that scan.
func (h *Hub) Publish(ev model.ScanEvent) {
	h.mu.RLock()
	set := h.subs[ev.ScanID]
	for ch := range set {
		select {
		case ch <- ev:
		default:
			// Slow consumer drops live push; SSE reconnect replays from SQLite.
		}
	}
	h.mu.RUnlock()
}
