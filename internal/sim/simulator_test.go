package sim

import (
	"testing"
	"time"
)

func TestVirtualClock(t *testing.T) {
	clock := NewVirtualClock()

	if clock.Now() != 0 {
		t.Errorf("Initial time should be 0, got %v", clock.Now())
	}

	clock.Advance(100 * time.Millisecond)
	if clock.Now() != 100*time.Millisecond {
		t.Errorf("Time should be 100ms, got %v", clock.Now())
	}

	clock.Advance(200 * time.Millisecond)
	if clock.Now() != 300*time.Millisecond {
		t.Errorf("Time should be 300ms, got %v", clock.Now())
	}

	clock.SetSpeed(2.0)
	if clock.Speed() != 2.0 {
		t.Errorf("Speed should be 2.0, got %v", clock.Speed())
	}
}

func TestEventScheduler(t *testing.T) {
	clock := NewVirtualClock()
	scheduler := NewEventScheduler(clock)

	counter := 0

	scheduler.Schedule(100*time.Millisecond, func() {
		counter++
	})

	scheduler.Schedule(200*time.Millisecond, func() {
		counter += 2
	})

	scheduler.RunFor(150 * time.Millisecond)

	if counter != 1 {
		t.Errorf("After 150ms, counter should be 1, got %d", counter)
	}

	scheduler.RunFor(100 * time.Millisecond)

	if counter != 3 {
		t.Errorf("After 250ms, counter should be 3, got %d", counter)
	}
}

func TestEventSchedulerOrder(t *testing.T) {
	clock := NewVirtualClock()
	scheduler := NewEventScheduler(clock)

	var order []int

	scheduler.Schedule(300*time.Millisecond, func() {
		order = append(order, 3)
	})
	scheduler.Schedule(100*time.Millisecond, func() {
		order = append(order, 1)
	})
	scheduler.Schedule(200*time.Millisecond, func() {
		order = append(order, 2)
	})

	scheduler.Run()

	if len(order) != 3 {
		t.Errorf("Expected 3 events, got %d", len(order))
	}
	if order[0] != 1 || order[1] != 2 || order[2] != 3 {
		t.Errorf("Events executed in wrong order: %v", order)
	}
}

func TestEventSchedulerCancel(t *testing.T) {
	clock := NewVirtualClock()
	scheduler := NewEventScheduler(clock)

	counter := 0

	id1 := scheduler.Schedule(100*time.Millisecond, func() {
		counter++
	})
	scheduler.Schedule(200*time.Millisecond, func() {
		counter += 2
	})

	if !scheduler.Cancel(id1) {
		t.Error("Cancel should return true for valid ID")
	}

	if scheduler.Cancel(id1) {
		t.Error("Cancel should return false for already cancelled ID")
	}

	scheduler.Run()

	if counter != 2 {
		t.Errorf("Counter should be 2 after cancelling first event, got %d", counter)
	}
}

func TestEventSchedulerPending(t *testing.T) {
	clock := NewVirtualClock()
	scheduler := NewEventScheduler(clock)

	scheduler.Schedule(100*time.Millisecond, func() {})
	scheduler.Schedule(200*time.Millisecond, func() {})
	scheduler.Schedule(300*time.Millisecond, func() {})

	if scheduler.PendingEvents() != 3 {
		t.Errorf("Should have 3 pending events, got %d", scheduler.PendingEvents())
	}

	scheduler.RunFor(150 * time.Millisecond)

	if scheduler.PendingEvents() != 2 {
		t.Errorf("Should have 2 pending events after 150ms, got %d", scheduler.PendingEvents())
	}
}

func TestEventSchedulerStop(t *testing.T) {
	clock := NewVirtualClock()
	scheduler := NewEventScheduler(clock)

	counter := 0

	for i := 0; i < 100; i++ {
		scheduler.Schedule(time.Duration(i)*10*time.Millisecond, func() {
			counter++
		})
	}

	scheduler.Stop()
	scheduler.Run()

	if counter > 0 {
		t.Errorf("Stopped scheduler should not run events, but ran %d", counter)
	}
}
