package cli

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/web"
	"github.com/sgnd/cops/internal/engine/webactive"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/grant"
	"github.com/sgnd/cops/internal/home"
	"github.com/sgnd/cops/internal/out"
	"github.com/sgnd/cops/internal/ratebudget"
)

// The red check's intrusiveness. Passive (the default) only reads; active also
// runs the proof-only web checks, and needs a saved grant marked active.
const (
	modePassive = "passive"
	modeActive  = "active"
)

// redFlags are the red check's flags: every check's, plus the mode and the
// request rate an active run may use.
type redFlags struct {
	*checkFlags
	mode string
	rate int
}

func newRedFlags() *redFlags {
	f := &redFlags{checkFlags: newCheckFlags()}
	f.set.StringVar(&f.mode, "mode", modePassive, "how intrusive to be: `MODE` passive (read only) or active (proof-only web checks; needs a grant marked active)")
	f.set.IntVar(&f.rate, "rate", 0, "the most requests a second an active run may send, up to the ceiling; 0 uses the ceiling")
	return f
}

// activeBudget builds the shared request budget an active run paces through,
// at the active level (internal/ratebudget), from the person's --rate (which
// may only lower the rate, never raise it). It is a package variable so a test
// can stand in a budget with its own small numbers; the engine defines no
// rate, concurrency, total or timeout of its own.
var activeBudget = func(ratePerSec int) webactive.Budget {
	b, err := ratebudget.NewWithRate(ratebudget.Active, float64(ratePerSec))
	if err != nil {
		return nil // Active is a known level, so this does not happen
	}
	return b
}

// What a red check of a host covers, and what it will. The web and tls kinds
// are the passive checks: the TLS configuration, and the security headers and
// content security policy of the HTTPS response. Active checks that prove a
// weakness are a later, separate kind and are not here.
var (
	redKinds      = []finding.Kind{finding.KindService, finding.KindWeb, finding.KindTLS}
	redComingSoon = []finding.Kind{}
)

// runRedCheck looks at one host from the outside. This machine itself may be
// looked at by anyone. For every other host the check runs only inside a
// permission: a saved, scoped grant a person set once, or, with no grant, one
// run a person confirms at the terminal. An agent with no grant is refused.
func runRedCheck(c call) (Result, *out.Error) {
	f := newRedFlags()
	target, uerr := f.parse(c.rest)
	if uerr != nil {
		return Result{}, uerr
	}
	if f.mode != modePassive && f.mode != modeActive {
		return Result{}, out.Usage("--mode is passive or active")
	}
	kinds, leftOut, uerr := f.kinds(redKinds, redComingSoon)
	if uerr != nil {
		return Result{}, uerr
	}
	if target == "" {
		return Result{}, out.Usage("give the host to look at: a name or an address")
	}
	host, own, ok := parseHost(target)
	if !ok {
		return Result{}, out.Usage("the target is not one host name or address; give it without a scheme, a port, a path or a range")
	}
	if f.mode == modeActive {
		return runActiveRedCheck(c, f, host, kinds, leftOut)
	}
	if own {
		return runCheck(TeamRed, host, false, f.checkFlags, kinds, leftOut, redComingSoon, nil,
			newExposure(exposure.Config{OnlyLoopback: true}), newWeb(web.Config{OnlyLoopback: true}))
	}
	// A saved, scoped permission lets the check run without asking, inside the
	// scope it allows. It reads before a person confirms, so an agent the
	// person has authorised can run too.
	g, found, gerr := grantFor(host)
	if gerr != nil {
		return Result{}, gerr
	}
	if found {
		if g.Expired(time.Now()) {
			return Result{}, out.NeedsPerson("the saved permission for %s ended on %s; a person must authorise it again before another check", host, g.Until)
		}
		prefixes, err := g.Prefixes()
		if err != nil {
			return Result{}, out.NeedsPerson("the saved permission for %s allows no address; a person must set its scope again", host)
		}
		return runCheck(TeamRed, host, false, f.checkFlags, kinds, leftOut, redComingSoon, []string{grantNote(host, g)},
			newExposure(exposure.Config{Allow: prefixes}), newWeb(web.Config{Allow: prefixes}))
	}
	// No saved permission: only a person at the terminal may allow this one
	// run. The host is not repeated in the refusal: an agent typed it.
	if c.agent || c.confirm == nil {
		return Result{}, out.NeedsPerson("looking at another machine needs a person: save a scoped permission with cops red grant add, or run this at a terminal")
	}
	if !c.confirm(host, redQuestion(host)) {
		return Result{}, out.NeedsPerson("not confirmed, so nothing was sent")
	}
	return runCheck(TeamRed, host, false, f.checkFlags, kinds, leftOut, redComingSoon, nil,
		newExposure(exposure.Config{ScopeToTarget: true}), newWeb(web.Config{ScopeToTarget: true}))
}

// runActiveRedCheck runs the proof-only active web checks. Active proof always
// needs a saved grant marked active: a passive grant, a missing grant, an
// expired one or a one-off terminal confirm never carry active. The engine is
// built only after that grant is read, so a run without one sends nothing.
func runActiveRedCheck(c call, f *redFlags, host string, kinds, leftOut []finding.Kind) (Result, *out.Error) {
	g, found, gerr := grantFor(host)
	if gerr != nil {
		return Result{}, gerr
	}
	if !found {
		return Result{}, out.NeedsPerson("active web proof needs a saved permission marked active; save one with cops red grant add --active, or run the passive check")
	}
	if g.Expired(time.Now()) {
		return Result{}, out.NeedsPerson("the saved permission for %s ended on %s; a person must authorise it again", host, g.Until)
	}
	if !g.AllowsActive() {
		return Result{}, out.NeedsPerson("the saved permission for %s does not allow active web proof; a person must grant it with cops red grant add --active", host)
	}
	prefixes, err := g.Prefixes()
	if err != nil {
		return Result{}, out.NeedsPerson("the saved permission for %s allows no address; a person must set its scope again", host)
	}
	budget := activeBudget(f.rate)
	if budget == nil {
		return Result{}, out.Errf(out.ExitError, "INTERNAL", "report this bug in cops", "the active request budget could not be built")
	}
	notes := []string{grantNote(host, g), "red: active web proof ran proof-only, inside the saved scope and the shared rate budget"}
	return runCheck(TeamRed, host, false, f.checkFlags, kinds, leftOut, redComingSoon, notes,
		newExposure(exposure.Config{Allow: prefixes}),
		newWeb(web.Config{Allow: prefixes}),
		newWebActive(webactive.Config{Allow: prefixes, Active: true}, budget))
}

// grantFor reads the saved permission for host, if there is one.
func grantFor(host string) (grant.Grant, bool, *out.Error) {
	dir, err := home.Dir()
	if err != nil {
		return grant.Grant{}, false, homeErr(err)
	}
	g, found, err := grant.Open(dir).For(host)
	if err != nil {
		return grant.Grant{}, false, homeErr(err)
	}
	return g, found, nil
}

// grantNote says, in the answer, that the check ran inside a saved permission.
func grantNote(host string, g grant.Grant) string {
	if g.Basis == grant.Authorised {
		return fmt.Sprintf("red: ran under the saved permission for %s, authorised until %s", host, g.Until)
	}
	return fmt.Sprintf("red: ran under the saved permission for %s, marked owned", host)
}

// newExposure and newWeb are variables so a test can read the settings they
// get.
var (
	newExposure  = exposure.New
	newWeb       = web.New
	newWebActive = webactive.New
)

func redQuestion(host string) string {
	return fmt.Sprintf("The red team will open one connection to each of %d ports of %s and ask what answers, and may open a second one, over TLS, to a port that gives no clear answer. It also opens a few connections to the HTTPS service to read its TLS settings and response headers. It sends no login and changes nothing.\nGo on only when the host is yours, or its owner allowed this test in writing.", len(exposure.Ports()), host)
}

var hostRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

// numberish is a name whose last part is a number: some resolvers read it
// as an address in an old notation, so it is not what it looks like.
var numberish = regexp.MustCompile(`(^|\.)(0x[0-9a-f]*|[0-9]+)$`)

// parseHost reads one host name or address. own is true for this machine's
// loopback; the engine holds the connection to that.
func parseHost(s string) (host string, own, ok bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		if a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return "", false, false
		}
		return a.String(), a.IsLoopback(), true
	}
	h := strings.ToLower(strings.TrimSuffix(s, "."))
	if len(h) > 253 || !hostRe.MatchString(h) || numberish.MatchString(h) {
		return "", false, false
	}
	return h, h == "localhost", true
}
