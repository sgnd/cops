package ratebudget

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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

// TestLevelTablePassiveAndTemplate pins the limits of the other two levels.
func TestLevelTablePassiveAndTemplate(t *testing.T) {
	for level, want := range map[Level]Limits{
		Passive:  {Rate: 3, Concurrency: 2, PerTarget: 300, RunTotal: 1500, RequestTimeout: 10 * time.Second, RunWallClock: 10 * time.Minute},
		Template: {Rate: 5, Concurrency: 4, PerTarget: 200, RunTotal: 1000, RequestTimeout: 10 * time.Second, RunWallClock: 10 * time.Minute},
	} {
		if lim, ok := LimitsFor(level); !ok || lim != want {
			t.Errorf("%s limits = %+v, %v, want %+v", level, lim, ok, want)
		}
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

// TestAcquireHoldsItsLock: the clock is read, and the counts after it, under
// the lock, and the lock is given back. It stands before the other tests of
// Acquire that wait: without the lock those end the whole test program.
func TestAcquireHoldsItsLock(t *testing.T) {
	b := newBudget(Limits{Rate: 1e6, Concurrency: 1, PerTarget: 10, RunTotal: 10, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
	var open atomic.Bool
	b.now = func() time.Time {
		if b.mu.TryLock() { // stays locked: Acquire unlocks it
			open.Store(true)
		}
		return time.Now()
	}
	done := make(chan error, 1)
	go func() {
		for range 2 {
			_, rel, err := b.Acquire(context.Background(), "host")
			if err != nil {
				done <- err
				return
			}
			rel()
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("two requests did not end: the lock or the token never came")
	}
	if open.Load() {
		t.Error("the clock was read without the lock")
	}
}

// TestAcquireRefusesWithoutALimit: a limit of zero or less sends nothing.
func TestAcquireRefusesWithoutALimit(t *testing.T) {
	for _, tt := range []struct {
		name string
		set  func(*Limits, int)
		want error
	}{
		{"rate", func(l *Limits, n int) { l.Rate = float64(n) }, ErrNoBudget},
		{"concurrency", func(l *Limits, n int) { l.Concurrency = n }, ErrNoBudget},
		{"run total", func(l *Limits, n int) { l.RunTotal = n }, ErrRunBudget},
		{"per target", func(l *Limits, n int) { l.PerTarget = n }, ErrTargetBudget},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, n := range []int{0, -1} {
				b := newBudget(Limits{Rate: 1e6, Concurrency: 1, PerTarget: 10, RunTotal: 10, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
				tt.set(&b.limits, n)
				if _, _, err := b.Acquire(context.Background(), "host"); !errors.Is(err, tt.want) {
					t.Errorf("limit %d: err = %v, want %v", n, err, tt.want)
				}
			}
		})
	}
}

// TestAcquireRefusesACanceledContextEveryTime: a free slot never wins over a
// context that is done. A select between the two picks by chance, so one try
// proves nothing. A limit that is reached as well is not the reason given.
func TestAcquireRefusesACanceledContextEveryTime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tt := range []struct {
		name                string
		perTarget, runTotal int
	}{
		{"no limit reached", 100, 100},
		{"the limit of the host reached", 0, 100},
		{"the limit of the run reached", 100, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newBudget(Limits{Rate: 1e6, Concurrency: 1, PerTarget: tt.perTarget, RunTotal: tt.runTotal, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
			for i := range 64 {
				if _, _, err := b.Acquire(ctx, "host"); !errors.Is(err, context.Canceled) {
					t.Fatalf("try %d: err = %v, want context.Canceled", i, err)
				}
			}
		})
	}
}

// TestAcquireAtTheRunDeadline: the run ends at its deadline, not after it.
func TestAcquireAtTheRunDeadline(t *testing.T) {
	for _, tt := range []struct {
		name string
		past time.Duration
		want error
	}{
		{"before", -time.Nanosecond, nil},
		{"at", 0, ErrRunDeadline},
		{"after", time.Nanosecond, ErrRunDeadline},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newBudget(Limits{Rate: 1e6, Concurrency: 1, PerTarget: 10, RunTotal: 10, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
			b.now = func() time.Time { return b.deadline.Add(tt.past) }
			_, rel, err := b.Acquire(context.Background(), "host")
			defer rel()
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestAcquireChecksAgainAroundTheToken: the run or the context may end after
// the count is reserved: before the token is taken, or while the request waits
// for it. The request is refused then, and holds no count and no slot. Acquire
// reads the clock when it reserves the count, before the token and after the
// wait; at the read named here the run or the context is over.
func TestAcquireChecksAgainAroundTheToken(t *testing.T) {
	for _, tt := range []struct {
		name   string
		tokens float64 // at the start; with none the request waits a millisecond
		read   int
		cancel bool // the context ends, not the run
		want   error
		left   float64 // the tokens after it
	}{
		{"the run ends before the token", 1, 2, false, ErrRunDeadline, 1},
		{"the context is canceled before the token", 1, 2, true, context.Canceled, 1},
		{"the run ends right after the token", 1, 3, false, ErrRunDeadline, 0},
		{"the run ends during the wait", 0, 3, false, ErrRunDeadline, -1},
		{"the context is canceled during the wait", 0, 3, true, context.Canceled, -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newBudget(Limits{Rate: 1000, Concurrency: 1, PerTarget: 10, RunTotal: 10, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
			b.tokens = tt.tokens
			start := b.lastFill
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads, open := 0, false
			b.now = func() time.Time {
				if b.mu.TryLock() { // stays locked: Acquire unlocks it
					open = true
				}
				reads++
				switch {
				case reads != tt.read:
				case tt.cancel:
					cancel()
				default:
					return b.deadline
				}
				return start
			}
			var reqCtx context.Context
			var err error
			done := make(chan struct{})
			go func() {
				defer close(done)
				reqCtx, _, err = b.Acquire(ctx, "host")
			}()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("Acquire did not end: the lock or the token never came")
			}
			if !errors.Is(err, tt.want) || reqCtx != nil {
				t.Fatalf("context %v, err = %v, want none and %v", reqCtx, err, tt.want)
			}
			if b.runTotal != 0 || b.perTarget["host"] != 0 || len(b.sem) != 0 || b.tokens != tt.left {
				t.Errorf("counted %d for the run and %d for the host, %d slots in use, %v tokens left; want 0, 0, 0 and %v", b.runTotal, b.perTarget["host"], len(b.sem), b.tokens, tt.left)
			}
			if open {
				t.Error("the clock was read without the lock")
			}
		})
	}
}

// TestAcquireGivesBackWhatItReserved: a second request that waits for a slot
// or for a token stops when its context or the run ends. It then costs no
// count and holds no slot. The time in the test is that of synctest.
func TestAcquireGivesBackWhatItReserved(t *testing.T) {
	for _, tt := range []struct {
		name     string
		held     bool // the first request keeps the only slot
		rate     float64
		wall     time.Duration
		patience time.Duration // of the context of the second request
		want     error
		after    time.Duration
	}{
		{"the context ends while it waits for a slot", true, 1e6, time.Minute, time.Second, context.DeadlineExceeded, time.Second},
		{"the run ends while it waits for a slot", true, 1e6, time.Second, time.Hour, ErrRunDeadline, time.Second},
		{"the context ends while it waits for a token", false, 0.1, time.Minute, time.Second, context.DeadlineExceeded, time.Second},
		{"the run ends before the token comes", false, 0.1, 5 * time.Second, time.Hour, ErrRunDeadline, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newBudget(Limits{Rate: tt.rate, Concurrency: 1, PerTarget: 10, RunTotal: 10, RequestTimeout: time.Minute, RunWallClock: tt.wall}, time.Now)
				_, rel, err := b.Acquire(context.Background(), "host")
				if err != nil {
					t.Fatal(err)
				}
				defer rel()
				slots := 1
				if !tt.held {
					rel()
					slots = 0
				}
				ctx, cancel := context.WithTimeout(context.Background(), tt.patience)
				defer cancel()
				start := time.Now()
				reqCtx, none, err := b.Acquire(ctx, "host")
				if !errors.Is(err, tt.want) || reqCtx != nil {
					t.Fatalf("context %v, err = %v, want none and %v", reqCtx, err, tt.want)
				}
				if got := time.Since(start); got != tt.after {
					t.Errorf("it stopped after %v, want %v", got, tt.after)
				}
				none() // frees no slot
				if b.runTotal != 1 || b.perTarget["host"] != 1 || len(b.sem) != slots {
					t.Errorf("counted %d for the run and %d for the host, %d slots in use; want 1, 1 and %d", b.runTotal, b.perTarget["host"], len(b.sem), slots)
				}
			})
		})
	}
}

// TestAcquireFollowsTheRate: at two requests a second each one comes half a
// second after the one before, and a pause saves up one token, not more.
func TestAcquireFollowsTheRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBudget(Limits{Rate: 2, Concurrency: 1, PerTarget: 10, RunTotal: 10, RequestTimeout: time.Second, RunWallClock: time.Minute}, time.Now)
		start := time.Now()
		for i, tt := range []struct{ pause, at time.Duration }{
			{0, 0},
			{0, 500 * time.Millisecond},
			{0, time.Second},
			{10 * time.Second, 11 * time.Second},
			{0, 11500 * time.Millisecond},
		} {
			time.Sleep(tt.pause)
			_, rel, err := b.Acquire(context.Background(), "host")
			if err != nil {
				t.Fatalf("request %d: %v", i, err)
			}
			rel()
			if got := time.Since(start); got != tt.at {
				t.Errorf("request %d came at %v, want %v", i, got, tt.at)
			}
		}
	})
}

// TestAcquireBoundsTheRequest: a request ends at its own timeout or with the
// run, whichever is sooner.
func TestAcquireBoundsTheRequest(t *testing.T) {
	for _, tt := range []struct {
		name                string
		timeout, wall, want time.Duration
	}{
		{"its timeout", 3 * time.Second, time.Minute, 3 * time.Second},
		{"the end of the run", 10 * time.Second, 4 * time.Second, 4 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newBudget(Limits{Rate: 1e6, Concurrency: 1, PerTarget: 10, RunTotal: 10, RequestTimeout: tt.timeout, RunWallClock: tt.wall}, time.Now)
				start := time.Now()
				reqCtx, rel, err := b.Acquire(context.Background(), "host")
				if err != nil {
					t.Fatal(err)
				}
				defer rel()
				if end, ok := reqCtx.Deadline(); !ok || end.Sub(start) != tt.want {
					t.Errorf("the request ends after %v (%v), want %v", end.Sub(start), ok, tt.want)
				}
			})
		})
	}
}
