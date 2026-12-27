package cli

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/web"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/grant"
	"github.com/sgnd/cops/internal/home"
	"github.com/sgnd/cops/internal/out"
)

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
	f := newCheckFlags()
	target, uerr := f.parse(c.rest)
	if uerr != nil {
		return Result{}, uerr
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
	if own {
		return runCheck(TeamRed, host, false, f, kinds, leftOut, redComingSoon, nil,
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
		return runCheck(TeamRed, host, false, f, kinds, leftOut, redComingSoon, []string{grantNote(host, g)},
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
	return runCheck(TeamRed, host, false, f, kinds, leftOut, redComingSoon, nil,
		newExposure(exposure.Config{ScopeToTarget: true}), newWeb(web.Config{ScopeToTarget: true}))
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
	newExposure = exposure.New
	newWeb      = web.New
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
