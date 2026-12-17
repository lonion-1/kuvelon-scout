package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestHardCap(t *testing.T) {
	l := New(100)
	if l.interval != time.Second {
		t.Fatal(l.interval)
	}
	th := NewThree(100, 100)
	if th.Program.interval != time.Second {
		t.Fatal("over plafon resets")
	}
	th = NewThree(10, 10)
	if th.Program.interval != 100*time.Millisecond {
		t.Fatal(th.Program.interval)
	}
	if err := th.Wait(context.Background(), "a.example", "p1"); err != nil {
		t.Fatal(err)
	}
}
