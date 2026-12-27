package cli

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/out"
)

// What a red check of a host covers, and what it will.
var (
	redKinds      = []finding.Kind{finding.KindService}
	redComingSoon = []finding.Kind{finding.KindWeb, finding.KindTLS}
)

// runRedCheck looks at one host from the outside. This machine itself may
// be looked at by anyone; every other host needs the yes of a person at the
// terminal, each time.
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
	if !own {
		// The host is not repeated: an agent typed it, and knows it.
		if c.agent || c.confirm == nil {
			return Result{}, out.NeedsPerson("looking at another machine needs a person at a terminal who says it is allowed")
		}
		if !c.confirm(host, redQuestion(host)) {
			return Result{}, out.NeedsPerson("not confirmed, so nothing was sent")
		}
	}
	res, cerr := runCheck(TeamRed, host, false, f, kinds, leftOut, redComingSoon, nil,
		newExposure(exposure.Config{OnlyLoopback: own}))
	if cerr != nil {
		return res, cerr
	}
	return f.writeReport(res, c.version)
}

// newExposure is a variable so a test can read the setting it gets.
var newExposure = exposure.New

func redQuestion(host string) string {
	return fmt.Sprintf("The red team will open one connection to each of %d ports of %s and ask what answers, and may open a second one, over TLS, to a port that gives no clear answer. It sends no login and changes nothing.\nGo on only when the host is yours, or its owner allowed this test in writing.", len(exposure.Ports()), host)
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
