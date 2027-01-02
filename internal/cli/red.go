package cli

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/template"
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

// redFlags are the red check's flags: every check's, plus the mode, a folder
// of open-format templates whose data-only checks run beside the built engines
// on a passive run, and the request rate of the active checks or the templates.
type redFlags struct {
	*checkFlags
	mode      string
	rate      int
	templates string
}

func newRedFlags() *redFlags {
	f := &redFlags{checkFlags: newCheckFlags(redKinds)}
	f.set.StringVar(&f.mode, "mode", modePassive, "how intrusive to be: `MODE` passive (read only) or active (proof-only web checks; needs a grant marked active)")
	f.set.IntVar(&f.rate, "rate", 0, "the most requests a second the active checks or the templates may send, up to the ceiling; 0 uses the ceiling; only with --mode active or --templates")
	f.set.StringVar(&f.templates, "templates", "", "also run the data-only checks in this `FOLDER` of open-format templates (http, tls, dns and tcp; a code or browser template is refused); not together with --mode active")
	return f
}

// check refuses a value or a mix of flags that would otherwise be dropped
// without a word. The active checks and the templates each send through a
// request budget of their own, so one run never does both: it would send more
// than one run may.
func (f *redFlags) check() *out.Error {
	if f.mode != modePassive && f.mode != modeActive {
		return out.Usage("--mode is passive or active")
	}
	if f.rate < 0 {
		return out.Usage("--rate is below zero; give a number of requests a second, or 0 for the ceiling")
	}
	templatesGiven := false
	f.set.Visit(func(fl *flag.Flag) { templatesGiven = templatesGiven || fl.Name == "templates" })
	switch {
	case templatesGiven && f.mode == modeActive:
		return out.Usage("--templates and --mode active do not run together; run two checks, one with --templates and one with --mode active")
	case templatesGiven && f.templates == "":
		return out.Usage("--templates names no folder; give one, or leave the flag out")
	case f.rate > 0 && !templatesGiven && f.mode != modeActive:
		return out.Usage("--rate sets the pace of the active checks or the templates; use it with --mode active or --templates, or leave it out")
	}
	return nil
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
	if uerr := f.check(); uerr != nil {
		return Result{}, uerr
	}
	kinds, leftOut, uerr := f.kinds(redKinds, redComingSoon)
	if uerr != nil {
		return Result{}, uerr
	}
	if f.mode == modeActive && !slices.Contains(kinds, finding.KindWeb) {
		return Result{}, out.Usage("--mode active checks only the web kind, which --only or --skip leaves out; keep web in, or leave --mode active out")
	}
	if target == "" {
		return Result{}, out.Usage("give the host to look at: a name or an address")
	}
	host, own, ok := parseHost(target)
	if !ok {
		return Result{}, notAHost(target)
	}
	if f.mode == modeActive {
		return runActiveRedCheck(c, f, host, kinds, leftOut)
	}
	tmpls, loaded, uerr := loadTemplates(f.templates)
	if uerr != nil {
		return Result{}, uerr
	}
	tmplNotes := templateNotes(tmpls, loaded, kinds)
	// engines builds the engines a red check runs under one egress scope: the
	// service (port) and passive web and tls engines always, and the template
	// engine when a person passed --templates. Every engine shares the one
	// scope, so a template reaches only what the built checks may.
	engines := func(onlyLoopback, scopeToTarget bool, allow []netip.Prefix) []engine.Engine {
		es := []engine.Engine{
			newExposure(exposure.Config{OnlyLoopback: onlyLoopback, ScopeToTarget: scopeToTarget, Allow: allow}),
			newWeb(web.Config{OnlyLoopback: onlyLoopback, ScopeToTarget: scopeToTarget, Allow: allow}),
		}
		if len(tmpls) > 0 {
			es = append(es, newTemplate(template.Config{
				Templates:     tmpls,
				OnlyLoopback:  onlyLoopback,
				ScopeToTarget: scopeToTarget,
				Allow:         allow,
				Person:        c.confirm != nil && !c.agent,
				Agent:         c.agent,
				Rate:          float64(f.rate),
			}))
		}
		return es
	}
	if own {
		return explained(runCheck(TeamRed, host, false, f.checkFlags, kinds, leftOut, redComingSoon, tmplNotes,
			engines(true, false, nil)...))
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
			return Result{}, noAddress(host)
		}
		return explained(runCheck(TeamRed, host, false, f.checkFlags, kinds, leftOut, redComingSoon, append([]string{grantNote(host, g)}, tmplNotes...),
			engines(false, false, prefixes)...))
	}
	// No saved permission: only a person at the terminal may allow this one
	// run. The host is not repeated in the refusal: an agent typed it.
	if c.agent || c.confirm == nil {
		return Result{}, out.NeedsPerson("looking at another machine needs a person: save a scoped permission with cops red grant add, or run this at a terminal")
	}
	if !c.confirm(host, redQuestion(host)) {
		return Result{}, out.NeedsPerson("not confirmed, so nothing was sent")
	}
	return explained(runCheck(TeamRed, host, false, f.checkFlags, kinds, leftOut, redComingSoon, tmplNotes,
		engines(false, true, nil)...))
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
		return Result{}, noAddress(host)
	}
	budget := activeBudget(f.rate)
	if budget == nil {
		return Result{}, out.Errf(out.ExitError, "INTERNAL", "report this bug in cops", "the active request budget could not be built")
	}
	notes := []string{grantNote(host, g), "red: active web proof ran proof-only, inside the saved scope and the shared rate budget"}
	return explained(runCheck(TeamRed, host, false, f.checkFlags, kinds, leftOut, redComingSoon, notes,
		newExposure(exposure.Config{Allow: prefixes}),
		newWeb(web.Config{Allow: prefixes}),
		newWebActive(webactive.Config{Allow: prefixes, Active: true}, budget)))
}

// loadTemplates reads the --templates folder, if one was given. It fails when
// the folder cannot be read, or has no template cops can run (so a typo is not
// a silent no-op). The folder a person typed is never echoed in the error.
func loadTemplates(dir string) ([]*template.Template, template.Loaded, *out.Error) {
	if dir == "" {
		return nil, template.Loaded{}, nil
	}
	tmpls, loaded, err := template.LoadDir(dir)
	if err != nil {
		return nil, template.Loaded{}, out.Errf(out.ExitNotFound, "NOT_FOUND", "give a folder of template files that can be read", "the templates folder could not be read")
	}
	if len(tmpls) == 0 {
		return nil, template.Loaded{}, out.Usage("the templates folder has no open-format template cops can run")
	}
	return tmpls, loaded, nil
}

// maxNameShown is how many characters of the name of a refused file a note
// gives.
const maxNameShown = 100

// templateNotes says which template files were refused, and that no template
// ran when kinds, the kinds asked for, has none that they check. File names
// are text from the folder, so they are cleaned and cut.
func templateNotes(tmpls []*template.Template, l template.Loaded, kinds []finding.Kind) []string {
	var notes []string
	if l.Refused > 0 {
		names := make([]string, len(l.RefusedFiles))
		for i, n := range l.RefusedFiles {
			names[i] = clean(n.Name)
			if r := []rune(names[i]); len(r) > maxNameShown {
				names[i] = string(r[:maxNameShown]) + "..."
			}
			names[i] += " (" + n.Reason + ")"
		}
		s := fmt.Sprintf("templates: %d refused, so not run: %s", l.Refused, strings.Join(names, ", "))
		if more := l.Refused - len(names); more > 0 {
			s += fmt.Sprintf(" and %d more", more)
		}
		notes = append(notes, s)
	}
	var checks []finding.Kind
	for _, t := range tmpls {
		if t.Scripted {
			continue // never run here, and counted as unsupported by the engine
		}
		for _, k := range t.Kinds() {
			if slices.Contains(kinds, k) {
				return notes
			}
			if !slices.Contains(checks, k) {
				checks = append(checks, k)
			}
		}
	}
	if len(checks) > 0 {
		notes = append(notes, fmt.Sprintf("templates: no template ran, as --only or --skip leaves out every kind they check: %s", join(checks)))
	}
	return notes
}

// grantFor reads the saved permission for host, if there is one. One that
// cops would not save, such as one edited by hand, is refused, with what is
// wrong with it.
func grantFor(host string) (grant.Grant, bool, *out.Error) {
	dir, err := home.Dir()
	if err != nil {
		return grant.Grant{}, false, homeErr(err)
	}
	g, found, err := grant.Open(dir).For(host)
	var bad *grant.EntryError
	if errors.As(err, &bad) {
		if _, serr := bad.Grant.Prefixes(); serr != nil {
			return grant.Grant{}, false, noAddress(host)
		}
		return grant.Grant{}, false, out.NeedsPerson("the saved permission for %s cannot be used: %v; a person must save it again with cops red grant add", host, bad.Err)
	}
	if err != nil {
		return grant.Grant{}, false, homeErr(err)
	}
	return g, found, nil
}

// noAddress refuses a saved permission whose scope is empty or not addresses.
func noAddress(host string) *out.Error {
	return out.NeedsPerson("the saved permission for %s allows no address; a person must set its scope again", host)
}

// grantNote says, in the answer, that the check ran inside a saved permission.
func grantNote(host string, g grant.Grant) string {
	if g.Basis == grant.Authorised {
		return fmt.Sprintf("red: ran under the saved permission for %s, authorised until %s", host, g.Until)
	}
	return fmt.Sprintf("red: ran under the saved permission for %s, marked owned", host)
}

// newExposure, newWeb, newWebActive and newTemplate are variables so a test can
// read the settings they get.
var (
	newExposure  = exposure.New
	newWeb       = web.New
	newWebActive = webactive.New
	newTemplate  = template.New
)

func redQuestion(host string) string {
	return fmt.Sprintf("The red team will open one connection to each of %d ports of %s and ask what answers, and may open a second one, over TLS, to a port that gives no clear answer. It also opens a few connections to the HTTPS service to read its TLS settings and response headers. It sends no login and changes nothing.\nGo on only when the host is yours, or its owner allowed this test in writing.", len(exposure.Ports()), host)
}

var hostRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

// numberish is a name whose last part is a number: some resolvers read it
// as an address in an old notation, so it is not what it looks like.
var numberish = regexp.MustCompile(`(^|\.)(0x[0-9a-f]*|[0-9]+)$`)

// notAHost is the error for a target that parseHost refuses. It does not
// repeat the target.
func notAHost(target string) *out.Error {
	if !isASCII(target) {
		return out.Usage("the target has a character that is not ASCII; give such a name in its xn-- form, such as xn--bcher-kva.example")
	}
	return out.Usage("the target is not one host name or address; give it without a scheme, a port, a path or a range")
}

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII })
}

// parseHost reads one host name or address. own is true for this machine's
// loopback; the engine holds the connection to that. A name that is not ASCII
// is refused as it was typed: ToLower makes an ASCII letter of a few others.
func parseHost(s string) (host string, own, ok bool) {
	if !isASCII(s) {
		return "", false, false
	}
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
