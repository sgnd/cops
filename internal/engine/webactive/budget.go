package webactive

import (
	"context"

	"github.com/sgnd/cops/internal/ratebudget"
)

// Budget is the one request budget an active run sends through. It is a
// dependency, not a thing this engine owns: internal/ratebudget decides how
// fast and how much cops may send to a host, from one table by level (passive /
// template / active). This engine runs at the active level. It defines no
// rate, concurrency, total or timeout of its own, so no engine can pace itself
// outside the shared table.
//
// *ratebudget.Budget satisfies this interface. It is kept small on purpose, so
// a test can stand in a budget with its own small numbers.
type Budget interface {
	// Acquire blocks until the budget permits one request to target, then
	// returns a per-request context (bounded by the budget's own request and
	// run timeouts) and a release to call when the request finishes. It refuses
	// when a per-target or run cap is reached, when the run wall clock has
	// passed, or when ctx is done. On any error the run stops and keeps the
	// findings so far.
	Acquire(ctx context.Context, target string) (context.Context, func(), error)
	// Limits are the effective ceilings of this run, used only for the dial
	// timeout; every number comes from the shared table.
	Limits() ratebudget.Limits
}
