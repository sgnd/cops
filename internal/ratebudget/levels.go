// Package ratebudget is the one place that decides how fast and how much cops
// may send to a host. Every network engine (crawl, template checks, active
// proof) acquires a slot from a Budget before each outbound request, so a run
// is bounded by one request-per-second rate, one concurrency cap, one
// per-target and one run-wide request count, and per-request and whole-run
// timeouts — all read from a single table by level.
//
// It sits beside internal/egress: egress decides WHERE a request may go
// (addresses), ratebudget decides HOW FAST and HOW MUCH. A Budget never
// relaxes the egress gate; the two compose, both must pass.
//
// The default is fail-closed. An unknown level, or a zero-value Budget, bounds
// to nothing (refuses), never to an unlimited sender.
package ratebudget

import "time"

// Level is how intrusive a run is, and so how much of a host's time cops may
// take. The three mirror the grant level and the engine kinds.
type Level string

const (
	// Passive is an ordinary crawl/read/discover run: the lightest touch.
	Passive Level = "passive"
	// Template is a template-check run: a bounded probe set per target.
	Template Level = "template"
	// Active is an active-proof run (OP40): the decided ceilings, and the
	// slowest rate because it sends crafted inputs.
	Active Level = "active"
)

// Limits is the whole budget for one run at one level. Every field is a
// ceiling: a Budget never sends faster, more concurrently, or more in total
// than these say, and --rate from a person may only lower Rate.
type Limits struct {
	// Rate is the request-per-second ceiling to one target.
	Rate float64
	// Concurrency is the most requests in flight to one target at once.
	Concurrency int
	// PerTarget is the most requests a run sends to one target.
	PerTarget int
	// RunTotal is the most requests a run sends across every target.
	RunTotal int
	// RequestTimeout bounds a single request.
	RequestTimeout time.Duration
	// RunWallClock bounds the whole run.
	RunWallClock time.Duration
}

// HardCeilingRate is the single hard ceiling: no level's Rate is above it, and
// a test proves it. cops never sends faster than this to any host, at any
// level. It equals the active rate on purpose — the most intrusive run sets
// the pace for all of them.
const HardCeilingRate = 5.0

// HardCeilingConcurrency is the matching cap on in-flight requests: no level
// goes above it.
const HardCeilingConcurrency = 4

// table maps each level to its limits. Every row is CONFIRMED (2026-12-28,
// chief): passive 3 req/s, template 5, active 5, with the concurrency, per-
// target and run totals as written (the active run total of 10000 is the
// accepted missing number). These numbers are NOT YET MEASURED; a ceiling is
// RAISED ONLY ON A MEASURED RUN (templates in a typical set, requests per
// template, wall time at the rate on a host of ours) and only with the chief's
// word. `--rate` from a person may only lower a level's rate, never raise it.
// Do not change a number without that evidence and decision.
var table = map[Level]Limits{
	// Passive: safe reads, but gentle on the host. A crawl may touch many
	// pages, so the per-target and run counts are the highest, while the
	// rate is the lowest of the three.
	Passive: {
		Rate:           3,
		Concurrency:    2,
		PerTarget:      300,
		RunTotal:       1500,
		RequestTimeout: 10 * time.Second,
		RunWallClock:   10 * time.Minute,
	},
	// Template: a bounded probe set per target. The per-target count keeps
	// today's template budget (~150, rounded to 200); the old ad-hoc
	// 20 req/s is clamped down to the hard ceiling.
	Template: {
		Rate:           5,
		Concurrency:    4,
		PerTarget:      200,
		RunTotal:       1000,
		RequestTimeout: 10 * time.Second,
		RunWallClock:   10 * time.Minute,
	},
	// Active: the decided ceilings. RunTotal (10000) is proposed; it lets a
	// run prove several in-scope hosts without multiplying the per-target
	// cap into a flood.
	Active: {
		Rate:           5,
		Concurrency:    4,
		PerTarget:      2000,
		RunTotal:       10000,
		RequestTimeout: 10 * time.Second,
		RunWallClock:   10 * time.Minute,
	},
}

// LimitsFor returns the ceiling table for level. ok is false for an unknown
// level, so a caller fails closed instead of inventing a budget.
func LimitsFor(level Level) (lim Limits, ok bool) {
	lim, ok = table[level]
	return lim, ok
}

// clampRate returns the rate a run may use: the level ceiling when requested
// is zero or at/above the ceiling, else requested. A requested rate above the
// ceiling is never granted — it is clamped down, never up.
func clampRate(ceiling, requested float64) float64 {
	if requested <= 0 || requested >= ceiling {
		return ceiling
	}
	return requested
}
