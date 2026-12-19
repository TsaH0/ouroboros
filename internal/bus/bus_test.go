package bus

import (
	"sync"
	"testing"
	"time"
)

type evA struct{ N int }
type evB struct{ S string }

func TestPublishFansOutToEverySubscriber(t *testing.T) {
	b := New()
	s1 := b.Subscribe(4, nil)
	s2 := b.Subscribe(4, nil)
	b.Publish(evA{1})
	for _, s := range []*Subscription{s1, s2} {
		select {
		case e := <-s.C:
			if e.(evA).N != 1 {
				t.Fatalf("got %v", e)
			}
		case <-time.After(time.Second):
			t.Fatal("event not delivered")
		}
	}
}

func TestFilterSelectsTypes(t *testing.T) {
	b := New()
	s := b.Subscribe(4, Types(evB{}))
	b.Publish(evA{1})
	b.Publish(evB{"x"})
	if e := <-s.C; e.(evB).S != "x" {
		t.Fatalf("got %v", e)
	}
	select {
	case e := <-s.C:
		t.Fatalf("unexpected %v", e)
	default:
	}
}

// A subscriber that never reads must not block the publisher: the proxy calls
// Publish on request goroutines.
func TestSlowSubscriberNeverBlocksPublisher(t *testing.T) {
	b := New()
	s := b.Subscribe(2, nil)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			b.Publish(evA{i})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked on a full subscriber")
	}
	if s.Dropped() != 998 {
		t.Fatalf("dropped = %d, want 998", s.Dropped())
	}
}

func TestCloseClosesSubscriptionsAndIgnoresLaterPublishes(t *testing.T) {
	b := New()
	s := b.Subscribe(1, nil)
	b.Close()
	if _, ok := <-s.C; ok {
		t.Fatal("channel should be closed")
	}
	b.Publish(evA{1}) // must not panic
	s.Unsubscribe()   // idempotent after Close
	late := b.Subscribe(1, nil)
	if _, ok := <-late.C; ok {
		t.Fatal("subscription after Close should be closed")
	}
}

func TestHandleDeliversTypedEventsAndStops(t *testing.T) {
	b := New()
	var mu sync.Mutex
	var got []int
	stop := Handle(b, 8, func(e evA) {
		mu.Lock()
		got = append(got, e.N)
		mu.Unlock()
	})
	b.Publish(evA{1})
	b.Publish(evB{"ignored"})
	b.Publish(evA{2})
	deadline := time.Now().Add(time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	if len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("got %v", got)
	}
	if b.Subscribers() != 0 {
		t.Fatal("stop should unsubscribe")
	}
}

func TestConcurrentPublishSubscribe(t *testing.T) {
	b := New()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				b.Publish(evA{j})
			}
		}()
		go func() {
			defer wg.Done()
			s := b.Subscribe(4, nil)
			s.Unsubscribe()
		}()
	}
	wg.Wait()
	b.Close()
}
