package cli

import (
	"fmt"
	"time"

	"github.com/sgnd/cops/internal/engine/surface"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/out"
)

// Attack-surface discovery maps what a domain exposes: it resolves the target,
// reads the names its TLS certificate lists, and reports each discovered host
// as an asset. It never widens the permitted scope on its own. A discovered
// host whose address is inside the scope is an asset the person may check; a
// host outside the scope is reported as found, not checked, and needs its own
// permission before cops reaches it. Discovery runs under the same saved or
// confirmed permission as a red check: an agent with no grant is refused.

// What discovery covers, and what it will. There is one kind, domain, for the
// external surface of a target.
var (
	discoverKinds      = []finding.Kind{finding.KindDomain}
	discoverComingSoon = []finding.Kind{}
)

// newSurface is a variable so a test can read the settings it gets.
var newSurface = surface.New

// runRedDiscover maps the attack surface of one domain. Like a red check, this
// machine may be looked at by anyone; for every other target it runs only
// inside a permission: a saved, scoped grant, or one run a person confirms at
// the terminal. Discovery reaches no host the scope does not allow.
func runRedDiscover(c call) (Result, *out.Error) {
	f := newCheckFlags(discoverKinds)
	target, uerr := f.parse(c.rest)
	if uerr != nil {
		return Result{}, uerr
	}
	kinds, leftOut, uerr := f.kinds(discoverKinds, discoverComingSoon)
	if uerr != nil {
		return Result{}, uerr
	}
	if target == "" {
		return Result{}, out.Usage("give the domain to discover: a name or an address")
	}
	host, own, ok := parseHost(target)
	if !ok {
		return Result{}, out.Usage("the target is not one host name or address; give it without a scheme, a port, a path or a range")
	}
	if own {
		return runCheck(TeamRed, host, false, f, kinds, leftOut, discoverComingSoon, nil,
			newSurface(surface.Config{OnlyLoopback: true}))
	}
	// A saved, scoped permission lets discovery run without asking, inside the
	// scope it allows. A discovered host outside that scope is reported, not
	// reached, so discovery cannot widen the permission.
	g, found, gerr := grantFor(host)
	if gerr != nil {
		return Result{}, gerr
	}
	if found {
		if g.Expired(time.Now()) {
			return Result{}, out.NeedsPerson("the saved permission for %s ended on %s; a person must authorise it again before discovery", host, g.Until)
		}
		prefixes, err := g.Prefixes()
		if err != nil {
			return Result{}, out.NeedsPerson("the saved permission for %s allows no address; a person must set its scope again", host)
		}
		return runCheck(TeamRed, host, false, f, kinds, leftOut, discoverComingSoon, []string{grantNote(host, g)},
			newSurface(surface.Config{Allow: prefixes}))
	}
	// No saved permission: only a person at the terminal may allow this one
	// run. The target is not repeated in the refusal: an agent typed it.
	if c.agent || c.confirm == nil {
		return Result{}, out.NeedsPerson("discovering another domain's surface needs a person: save a scoped permission with cops red grant add, or run this at a terminal")
	}
	if !c.confirm(host, discoverQuestion(host)) {
		return Result{}, out.NeedsPerson("not confirmed, so nothing was sent")
	}
	return runCheck(TeamRed, host, false, f, kinds, leftOut, discoverComingSoon, nil,
		newSurface(surface.Config{ScopeToTarget: true}))
}

func discoverQuestion(host string) string {
	return fmt.Sprintf("cops will resolve %s, open one connection to read its TLS certificate for the names it lists, and open one connection to each discovered host that is inside the permitted scope to see whether it answers. A discovered host outside the scope is reported as found, not checked, and is never reached: it needs its own permission. cops sends no login and changes nothing.\nGo on only when the domain is yours, or its owner allowed this in writing.", host)
}
