package ratebudget

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLevelTableActiveCeilings pins the decided active ceilings exactly
// (2026-12-28, chief). A change to these numbers must be a deliberate one.
func TestLevelTableActiveCeilings(t *testing.T) {
	lim, ok := LimitsFor(Active)
	if !ok {
		t.Fatal("active level missing from the table")
	}
	want := Limits{
		Rate:           5,
		Concurrency:    4,
		PerTarget:      2000,
		RunTotal:       10000,
		RequestTimeout: 10 * time.Second,
		RunWallClock:   10 * time.Minute,
	}
	if lim != want {
		t.Fatalf("active limits = %+v, want %+v", lim, want)
	}
}

// TestHardCeilings proves no level's rate or concurrency rises above the single
// hard ceiling — the whole point of one shared budget.
func TestHardCeilings(t *testing.T) {
	for _, level := range []Level{Passive, Template, Active} {
		lim, ok := LimitsFor(level)
		if !ok {
			t.Fatalf("level %q missing from the table", level)
		}
		if lim.Rate > HardCeilingRate {
			t.Errorf("level %q rate %v is above the hard ceiling %v", level, lim.Rate, HardCeilingRate)
		}
		if lim.Concurrency > HardCeilingConcurrency {
			t.Errorf("level %q concurrency %d is above the hard ceiling %d", level, lim.Concurrency, HardCeilingConcurrency)
		}
		if lim.Rate <= 0 || lim.Concurrency <= 0 || lim.PerTarget <= 0 || lim.RunTotal <= 0 {
			t.Errorf("level %q has a non-positive limit: %+v", level, lim)
		}
	}
}

// TestClampRateOnlyLowers: --rate may slow a run down, never speed it up.
func TestClampRateOnlyLowers(t *testing.T) {
	ceiling, _ := LimitsFor(Template)
	cases := []struct {
		name     string
		userRate float64
		want     float64
	}{
		{"above ceiling is clamped down", 100, ceiling.Rate},
		{"at ceiling stays at ceiling", ceiling.Rate, ceiling.Rate},
		{"below ceiling is honoured", 1.5, 1.5},
		{"zero means the ceiling", 0, ceiling.Rate},
		{"negative means the ceiling", -3, ceiling.Rate},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, err := NewWithRate(Template, c.userRate)
			if err != nil {
				t.Fatal(err)
			}
			if got := b.Limits().Rate; got != c.want {
				t.Errorf("rate = %v, want %v", got, c.want)
			}
		})
	}
}

// TestUnknownLevelRefused: an unknown level fails closed, no default budget.
func TestUnknownLevelRefused(t *testing.T) {
	if _, err := New(Level("bogus")); !errors.Is(err, ErrUnknownLevel) {
		t.Fatalf("New(bogus) err = %v, want ErrUnknownLevel", err)
	}
	if _, ok := LimitsFor(Level("")); ok {
		t.Error("empty level must not be in the table")
	}
}

// TestZeroValueFailsClosed: a zero-value or nil Budget sends nothing.
func TestZeroValueFailsClosed(t *testing.T) {
	var zero Budget
	if _, _, err := zero.Acquire(context.Background(), "t"); !errors.Is(err, ErrNoBudget) {
		t.Errorf("zero-value Acquire err = %v, want ErrNoBudget", err)
	}
	var nilB *Budget
	if _, _, err := nilB.Acquire(context.Background(), "t"); !errors.Is(err, ErrNoBudget) {
		t.Errorf("nil Acquire err = %v, want ErrNoBudget", err)
	}
	if (Limits{}) != nilB.Limits() {
		t.Error("nil Limits() must be the zero Limits")
	}
}

// TestPerTargetBudgetRefuses: a request over the per-target cap is refused.
func TestPerTargetBudgetRefuses(t *testing.T) {
	b := newBudget(Limits{Rate: 1e6, Concurrency: 4, PerTarget: 3, RunTotal: 100, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		_, rel, err := b.Acquire(ctx, "host")
		if err != nil {
			t.Fatalf("request %d refused early: %v", i, err)
		}
		rel()
	}
	if _, _, err := b.Acquire(ctx, "host"); !errors.Is(err, ErrTargetBudget) {
		t.Fatalf("over-cap request err = %v, want ErrTargetBudget", err)
	}
	// A different target still has its own budget.
	if _, rel, err := b.Acquire(ctx, "other"); err != nil {
		t.Fatalf("other target refused: %v", err)
	} else {
		rel()
	}
}

// TestRunBudgetRefuses: the run-wide cap bounds every target together.
func TestRunBudgetRefuses(t *testing.T) {
	b := newBudget(Limits{Rate: 1e6, Concurrency: 4, PerTarget: 100, RunTotal: 2, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		_, rel, err := b.Acquire(ctx, "h")
		if err != nil {
			t.Fatalf("request %d refused early: %v", i, err)
		}
		rel()
	}
	if _, _, err := b.Acquire(ctx, "h2"); !errors.Is(err, ErrRunBudget) {
		t.Fatalf("over run cap err = %v, want ErrRunBudget", err)
	}
}

// TestConcurrencyNeverExceedsCap: under many goroutines, in-flight requests
// never pass the concurrency cap. Run with -race.
func TestConcurrencyNeverExceedsCap(t *testing.T) {
	const cap = 4
	b := newBudget(Limits{Rate: 1e6, Concurrency: cap, PerTarget: 1000, RunTotal: 1000, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
	ctx := context.Background()
	var inFlight, peak int64
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, rel, err := b.Acquire(ctx, "host")
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			n := atomic.AddInt64(&inFlight, 1)
			for {
				old := atomic.LoadInt64(&peak)
				if n <= old || atomic.CompareAndSwapInt64(&peak, old, n) {
					break
				}
			}
			if n > cap {
				t.Errorf("in-flight %d exceeds cap %d", n, cap)
			}
			time.Sleep(time.Millisecond)
			atomic.AddInt64(&inFlight, -1)
			rel()
		}()
	}
	wg.Wait()
	if p := atomic.LoadInt64(&peak); p > cap {
		t.Fatalf("peak in-flight %d exceeds cap %d", p, cap)
	}
}

// TestRateIsPaced: a budget hands out requests no faster than its rate. With a
// rate of 500/s, ten requests span at least nine gaps of 2 ms.
func TestRateIsPaced(t *testing.T) {
	const rate = 500.0
	const n = 10
	b := newBudget(Limits{Rate: rate, Concurrency: 1, PerTarget: 100, RunTotal: 100, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < n; i++ {
		_, rel, err := b.Acquire(ctx, "host")
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		rel()
	}
	elapsed := time.Since(start)
	// One token is free at the start, so n requests cost (n-1) gaps.
	wantMin := time.Duration(float64(n-1)/rate*float64(time.Second)) * 9 / 10 // 10% slack
	if elapsed < wantMin {
		t.Fatalf("10 requests took %v, faster than the paced minimum %v", elapsed, wantMin)
	}
}

// TestRunDeadlineRefuses: once the run wall clock passes, Acquire refuses.
func TestRunDeadlineRefuses(t *testing.T) {
	b := newBudget(Limits{Rate: 1e6, Concurrency: 4, PerTarget: 100, RunTotal: 100, RequestTimeout: time.Second, RunWallClock: 20 * time.Millisecond}, time.Now)
	time.Sleep(30 * time.Millisecond)
	if _, _, err := b.Acquire(context.Background(), "host"); !errors.Is(err, ErrRunDeadline) {
		t.Fatalf("after deadline err = %v, want ErrRunDeadline", err)
	}
}

// TestRequestContextBounded: the per-request context carries the per-request
// timeout (bounded further by the run wall clock when that is sooner).
func TestRequestContextBounded(t *testing.T) {
	b := newBudget(Limits{Rate: 1e6, Concurrency: 1, PerTarget: 10, RunTotal: 10, RequestTimeout: 50 * time.Millisecond, RunWallClock: time.Minute}, time.Now)
	reqCtx, rel, err := b.Acquire(context.Background(), "host")
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	dl, ok := reqCtx.Deadline()
	if !ok {
		t.Fatal("per-request context has no deadline")
	}
	if d := time.Until(dl); d <= 0 || d > 60*time.Millisecond {
		t.Fatalf("per-request deadline in %v, want about 50ms", d)
	}
}

// TestReleaseFreesSlot: a released slot is reusable, and a double release is
// safe.
func TestReleaseFreesSlot(t *testing.T) {
	b := newBudget(Limits{Rate: 1e6, Concurrency: 1, PerTarget: 10, RunTotal: 10, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
	ctx := context.Background()
	_, rel1, err := b.Acquire(ctx, "host")
	if err != nil {
		t.Fatal(err)
	}
	rel1()
	rel1() // double release must not panic or free a second slot
	_, rel2, err := b.Acquire(ctx, "host")
	if err != nil {
		t.Fatalf("second acquire after release failed: %v", err)
	}
	rel2()
}

// TestAcquireRespectsCanceledContext: a done context is refused.
func TestAcquireRespectsCanceledContext(t *testing.T) {
	b, err := New(Active)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := b.Acquire(ctx, "host"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Acquire err = %v, want context.Canceled", err)
	}
}
