package ratebudget

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Errors a Budget returns. Each is a refusal before a request is sent, so a
// caller stops rather than reaching a host it may not.
var (
	// ErrNoBudget is returned by a zero-value Budget, or one built for an
	// unknown level: it bounds to nothing and sends nothing.
	ErrNoBudget = errors.New("ratebudget: no budget (fail closed)")
	// ErrUnknownLevel is returned by New for a level not in the table.
	ErrUnknownLevel = errors.New("ratebudget: unknown level")
	// ErrTargetBudget is returned when a target has had its per-target
	// request count.
	ErrTargetBudget = errors.New("ratebudget: per-target request budget reached")
	// ErrRunBudget is returned when the run has had its run-wide request
	// count.
	ErrRunBudget = errors.New("ratebudget: run-wide request budget reached")
	// ErrRunDeadline is returned when the run wall clock has passed.
	ErrRunDeadline = errors.New("ratebudget: run wall clock reached")
)

// Budget bounds the outbound requests of one run. It is safe for concurrent
// use by the many goroutines of an engine. One Budget is built per run with
// New; its counters and deadline belong to that run.
//
// The zero value is not usable and refuses every request (fail closed): build
// one with New or NewWithRate.
type Budget struct {
	limits Limits

	// sem is the concurrency cap: a buffered channel of Concurrency slots.
	// A request holds one slot between Acquire and release.
	sem chan struct{}

	// now is the clock, injectable in tests; nil means time.Now.
	now func() time.Time

	mu        sync.Mutex
	tokens    float64   // token bucket; may go negative to pace ahead
	lastFill  time.Time // when the bucket was last refilled
	runTotal  int       // requests reserved across every target
	perTarget map[string]int
	deadline  time.Time // run wall clock, set at New
}

// New builds a Budget for level at its full ceiling. An unknown level is
// refused with ErrUnknownLevel — no default, no "unlimited".
func New(level Level) (*Budget, error) {
	return NewWithRate(level, 0)
}

// NewWithRate builds a Budget for level, lowering the per-second rate to
// userRate when userRate is above zero and below the level ceiling. A userRate
// at or above the ceiling is clamped to the ceiling: --rate may only slow a
// run down, never speed it up.
func NewWithRate(level Level, userRate float64) (*Budget, error) {
	lim, ok := LimitsFor(level)
	if !ok {
		return nil, ErrUnknownLevel
	}
	lim.Rate = clampRate(lim.Rate, userRate)
	return newBudget(lim, time.Now), nil
}

// newBudget is the shared constructor; clock is the Budget's time source.
func newBudget(lim Limits, clock func() time.Time) *Budget {
	now := clock()
	b := &Budget{
		limits:    lim,
		sem:       make(chan struct{}, lim.Concurrency),
		now:       clock,
		tokens:    1, // one token to start, so the first request need not wait
		lastFill:  now,
		perTarget: make(map[string]int),
		deadline:  now.Add(lim.RunWallClock),
	}
	return b
}

// Limits returns the effective limits of this run, after any rate clamp.
func (b *Budget) Limits() Limits {
	if b == nil {
		return Limits{}
	}
	return b.limits
}

// usable reports whether b can bound a run. A nil or zero-value Budget, or one
// with a non-positive rate or concurrency, is not usable and refuses.
func (b *Budget) usable() bool {
	return b != nil && b.sem != nil && b.limits.Rate > 0 && b.limits.Concurrency > 0
}

// Acquire blocks until the budget permits one request to target, then returns
// a per-request context and a release func the caller must call when the
// request finishes (use defer). The context is bounded by the per-request
// timeout and the remaining run wall clock.
//
// It refuses — without blocking on a token — when a per-target or run-wide
// request count is reached (ErrTargetBudget, ErrRunBudget), when the run wall
// clock has passed (ErrRunDeadline), when the budget is not usable
// (ErrNoBudget), or when ctx is done (ctx.Err()). On any error the returned
// context is nil and release is a no-op.
//
// The order is deliberate: the count is reserved first (so a cap refuses at
// once), then a concurrency slot, then a rate token. A failure after a
// reservation rolls it back, so a refused request never costs the budget.
func (b *Budget) Acquire(ctx context.Context, target string) (context.Context, func(), error) {
	noop := func() {}
	if !b.usable() {
		return nil, noop, ErrNoBudget
	}
	if err := ctx.Err(); err != nil {
		return nil, noop, err
	}

	// Reserve the count under the lock; refuse at once on a cap or deadline.
	b.mu.Lock()
	if !b.now().Before(b.deadline) {
		b.mu.Unlock()
		return nil, noop, ErrRunDeadline
	}
	if b.runTotal >= b.limits.RunTotal {
		b.mu.Unlock()
		return nil, noop, ErrRunBudget
	}
	if b.perTarget[target] >= b.limits.PerTarget {
		b.mu.Unlock()
		return nil, noop, ErrTargetBudget
	}
	b.runTotal++
	b.perTarget[target]++
	b.mu.Unlock()

	rollback := func() {
		b.mu.Lock()
		b.runTotal--
		b.perTarget[target]--
		b.mu.Unlock()
	}

	// Acquire a concurrency slot, or give the reservation back on cancel/deadline.
	deadlineTimer := time.NewTimer(time.Until(b.deadline))
	defer deadlineTimer.Stop()
	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		rollback()
		return nil, noop, ctx.Err()
	case <-deadlineTimer.C:
		rollback()
		return nil, noop, ErrRunDeadline
	}

	// Wait for a rate token.
	if err := b.waitToken(ctx); err != nil {
		<-b.sem // release the slot
		rollback()
		return nil, noop, err
	}

	// Build the per-request context, bounded by the per-request timeout and
	// the run wall clock, whichever is sooner.
	reqCtx, cancel := context.WithTimeout(ctx, b.limits.RequestTimeout)
	if d := time.Until(b.deadline); d < b.limits.RequestTimeout {
		cancel()
		reqCtx, cancel = context.WithDeadline(ctx, b.deadline)
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			cancel()
			<-b.sem // free the concurrency slot
		})
	}
	return reqCtx, release, nil
}

// clock reads the time. The error says that ctx or the run is over by then.
// The caller holds b.mu.
func (b *Budget) clock(ctx context.Context) (time.Time, error) {
	now := b.now()
	if err := ctx.Err(); err != nil {
		return now, err
	}
	if !now.Before(b.deadline) {
		return now, ErrRunDeadline
	}
	return now, nil
}

// waitToken reserves one rate token, sleeping until it is available. It never
// sleeps past ctx or the run deadline. Both are checked before the token is
// taken, as the wait for a slot may have lasted until then, and again after the
// sleep, as the timer may fire late or together with the end of ctx.
func (b *Budget) waitToken(ctx context.Context) error {
	b.mu.Lock()
	now, err := b.clock(ctx)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	// Refill since the last reservation, capped at a one-token burst.
	elapsed := now.Sub(b.lastFill).Seconds()
	b.lastFill = now
	b.tokens += elapsed * b.limits.Rate
	if b.tokens > 1 {
		b.tokens = 1
	}
	b.tokens-- // reserve this request's token; may go negative to pace ahead
	var wait time.Duration
	if b.tokens < 0 {
		wait = time.Duration(-b.tokens / b.limits.Rate * float64(time.Second))
	}
	deadline := b.deadline
	b.mu.Unlock()

	if wait <= 0 {
		return nil
	}
	if !now.Add(wait).Before(deadline) {
		return ErrRunDeadline
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		b.mu.Lock()
		defer b.mu.Unlock()
		_, err := b.clock(ctx)
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
