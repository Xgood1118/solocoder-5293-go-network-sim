package sim

import (
	"container/heap"
	"sync"
	"time"
)

type VirtualClock struct {
	mu      sync.Mutex
	current time.Duration
	speed   float64
}

func NewVirtualClock() *VirtualClock {
	return &VirtualClock{
		current: 0,
		speed:   1.0,
	}
}

func (c *VirtualClock) Now() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current
}

func (c *VirtualClock) Advance(delta time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current += delta
}

func (c *VirtualClock) SetSpeed(speed float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.speed = speed
}

func (c *VirtualClock) Speed() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.speed
}

type Event struct {
	Time    time.Duration
	ID      uint64
	Handler func()
}

type eventHeap []*Event

func (h eventHeap) Len() int           { return len(h) }
func (h eventHeap) Less(i, j int) bool { return h[i].Time < h[j].Time }
func (h eventHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }

func (h *eventHeap) Push(x interface{}) {
	*h = append(*h, x.(*Event))
}

func (h *eventHeap) Pop() interface{} {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[0 : n-1]
	return item
}

type EventScheduler struct {
	mu       sync.Mutex
	clock    *VirtualClock
	events   eventHeap
	nextID   uint64
	running  bool
	stopCh   chan struct{}
	pauseCh  chan struct{}
	paused   bool
}

func NewEventScheduler(clock *VirtualClock) *EventScheduler {
	return &EventScheduler{
		clock:   clock,
		events:  make(eventHeap, 0),
		nextID:  1,
		stopCh:  make(chan struct{}),
		pauseCh: make(chan struct{}),
	}
}

func (s *EventScheduler) Schedule(delay time.Duration, handler func()) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()

	id := s.nextID
	s.nextID++

	evt := &Event{
		Time:    s.clock.Now() + delay,
		ID:      id,
		Handler: handler,
	}
	heap.Push(&s.events, evt)
	return id
}

func (s *EventScheduler) ScheduleAt(at time.Duration, handler func()) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()

	id := s.nextID
	s.nextID++

	evt := &Event{
		Time:    at,
		ID:      id,
		Handler: handler,
	}
	heap.Push(&s.events, evt)
	return id
}

func (s *EventScheduler) Cancel(id uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i, evt := range s.events {
		if evt.ID == id {
			heap.Remove(&s.events, i)
			return true
		}
	}
	return false
}

func (s *EventScheduler) Run() {
	s.running = true
	s.paused = false

	for s.running {
		s.mu.Lock()
		if s.events.Len() == 0 {
			s.mu.Unlock()
			return
		}

		evt := heap.Pop(&s.events).(*Event)
		now := s.clock.Now()

		if evt.Time > now {
			delta := evt.Time - now
			s.clock.Advance(delta)
		}
		s.mu.Unlock()

		if evt.Handler != nil {
			evt.Handler()
		}

		if s.paused {
			<-s.pauseCh
		}
	}
}

func (s *EventScheduler) RunFor(duration time.Duration) {
	endTime := s.clock.Now() + duration
	s.running = true
	s.paused = false

	for s.running {
		s.mu.Lock()
		if s.events.Len() == 0 {
			s.mu.Unlock()
			return
		}

		evt := heap.Pop(&s.events).(*Event)
		if evt.Time > endTime {
			heap.Push(&s.events, evt)
			s.clock.Advance(endTime - s.clock.Now())
			s.mu.Unlock()
			return
		}

		now := s.clock.Now()
		if evt.Time > now {
			delta := evt.Time - now
			s.clock.Advance(delta)
		}
		s.mu.Unlock()

		if evt.Handler != nil {
			evt.Handler()
		}
	}
}

func (s *EventScheduler) Stop() {
	s.running = false
}

func (s *EventScheduler) Pause() {
	s.paused = true
}

func (s *EventScheduler) Resume() {
	if s.paused {
		s.paused = false
		s.pauseCh <- struct{}{}
	}
}

func (s *EventScheduler) PendingEvents() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.events.Len()
}
