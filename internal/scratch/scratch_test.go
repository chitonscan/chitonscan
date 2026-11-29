package scratch

import (
	"errors"
	"sync"
	"testing"
)

func TestReservationSetGrowShrinkClose(t *testing.T) {
	l := New(100)
	a, b := l.NewReservation(), l.NewReservation()
	if err := a.Set(60); err != nil {
		t.Fatal(err)
	}
	if err := b.Set(50); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second 50 of 100 with 60 reserved: %v, want busy", err)
	}
	if b.Held() != 0 || l.Reserved() != 60 {
		t.Fatalf("a refused reservation must change nothing: held %d reserved %d", b.Held(), l.Reserved())
	}
	if err := b.Set(101); !errors.Is(err, ErrNever) {
		t.Fatalf("more than the total: %v, want never", err)
	}
	if !b.Grow(40) || b.Grow(1) {
		t.Fatal("Grow takes what is free and no more")
	}
	a.Shrink(30)
	if l.Free() != 30 || a.Held() != 30 {
		t.Fatalf("after shrinking: free %d, held %d", l.Free(), a.Held())
	}
	if err := a.Set(10); err != nil || l.Reserved() != 50 {
		t.Fatalf("lowering cannot fail: %v, reserved %d", err, l.Reserved())
	}
	a.Close()
	a.Close()
	b.Close()
	if l.Reserved() != 0 {
		t.Fatalf("closing gives everything back: %d", l.Reserved())
	}
}

func TestSetAboveTotalButWithinHeldIsNotNever(t *testing.T) {
	l := New(10)
	r := l.NewReservation()
	if err := r.Set(10); err != nil {
		t.Fatal(err)
	}
	if err := r.Set(10); err != nil {
		t.Fatalf("setting the same value again: %v", err)
	}
}

func TestNegativeTotalIsZero(t *testing.T) {
	l := New(-5)
	if err := l.NewReservation().Set(1); !errors.Is(err, ErrNever) {
		t.Fatalf("nothing fits a zero ledger: %v", err)
	}
}

func TestConcurrentReservationsNeverOvercommit(t *testing.T) {
	l := New(1000)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := l.NewReservation()
			for j := 0; j < 200; j++ {
				if r.Set(100) == nil {
					if l.Reserved() > l.Total() {
						t.Error("overcommitted")
					}
					r.Close()
				}
			}
		}()
	}
	wg.Wait()
	if l.Reserved() != 0 {
		t.Fatalf("left %d reserved", l.Reserved())
	}
}
