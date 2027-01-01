package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/sgnd/cops/internal/grant"
	"github.com/sgnd/cops/internal/home"
	"github.com/sgnd/cops/internal/out"
)

// A grant is the red team's saved, scoped permission: it records that a
// person allows cops to reach a target, and the egress scope the reach stays
// inside. Writing one is person-only; a red check then reads it instead of
// asking each time. These are the add, list and remove of that permission.

// grantAddFlags are the flags of a saved permission.
type grantAddFlags struct {
	set    *flag.FlagSet
	until  string
	ref    string
	scope  string
	active bool
}

func newGrantAddFlags() *grantAddFlags {
	f := &grantAddFlags{set: flag.NewFlagSet("add", flag.ContinueOnError)}
	f.set.SetOutput(io.Discard) // its messages repeat what was typed
	f.set.StringVar(&f.until, "until", "", "the `DATE` (YYYY-MM-DD, UTC) a written authorisation runs to; without it the target is marked owned")
	f.set.StringVar(&f.ref, "ref", "", "a `REFERENCE` for the authorisation, such as a ticket or a contract")
	f.set.StringVar(&f.scope, "scope", "", "the addresses and CIDRs a check may reach, separated by commas; the target's own addresses by default")
	f.set.BoolVar(&f.active, "active", false, "also allow the proof-only active web checks under this grant (person-only); without it the grant is passive")
	return f
}

// runRedGrantAdd saves a scoped permission for a target. Only a person may:
// the saved grant carries the permission to touch the target, and an agent
// can never grant itself one.
func runRedGrantAdd(c call) (Result, *out.Error) {
	f := newGrantAddFlags()
	target, uerr := targetThenFlags(f.set, c.rest, "add")
	if uerr != nil {
		return Result{}, uerr
	}
	// This covers --active too: an agent that passes --active still lands
	// here and is refused, so an agent can never grant itself active.
	if perr := refuseAgent(c, Key{Scope: "grant", Verb: "add"}); perr != nil {
		return Result{}, perr
	}
	host, _, ok := parseHost(target)
	if !ok {
		return Result{}, out.Usage("the target is not one host name or address; give it without a scheme, a port, a path or a range")
	}
	if !c.confirm(host, grantAddQuestion(host)) {
		return Result{}, out.NeedsPerson("not confirmed, so nothing was saved")
	}
	g := grant.Grant{Target: host, By: grant.Person, Granted: time.Now().UTC().Format(time.RFC3339)}
	if f.until != "" {
		end, err := parseUntil(f.until)
		if err != nil {
			return Result{}, out.Usage("--until is not a date of the form YYYY-MM-DD")
		}
		if end.Year() > 9999 { // the stored form has four digits for the year
			return Result{}, out.Usage("--until is too late; the last date it takes is 9999-12-30")
		}
		g.Basis, g.Until, g.Ref = grant.Authorised, end.Format(time.RFC3339), strings.TrimSpace(f.ref)
	} else {
		g.Basis = grant.Owned
		if strings.TrimSpace(f.ref) != "" {
			return Result{}, out.Usage("--ref is for an authorisation; give --until as well, or leave both out for a target you own")
		}
	}
	if f.active {
		g.Level = grant.Active
	}
	scope, uerr := scopeOf(f.scope, host)
	if uerr != nil {
		return Result{}, uerr
	}
	g.Scope = scope
	dir, herr := homeDir()
	if herr != nil {
		return Result{}, herr
	}
	if err := grant.Open(dir).Put(g); err != nil {
		return Result{}, homeErr(err)
	}
	return Result{Data: g, Text: addText(g)}, nil
}

// runRedGrantList lists the saved permissions. It only reads, so an agent may
// run it.
func runRedGrantList(c call) (Result, *out.Error) {
	if rest := trimDashDash(c.rest); len(rest) > 0 {
		return Result{}, out.Usage("list takes no target")
	}
	dir, herr := homeDir()
	if herr != nil {
		return Result{}, herr
	}
	gs, err := grant.Open(dir).List()
	if err != nil {
		return Result{}, homeErr(err)
	}
	ls := make([]listedGrant, len(gs))
	for i, g := range gs {
		ls[i] = listedGrant{Grant: g, Problem: problem(g, i > 0 && gs[i-1].Target == g.Target)}
	}
	return Result{Data: map[string]any{"grants": ls}, Text: listText(ls)}, nil
}

// listedGrant is a saved permission as list shows it.
type listedGrant struct {
	grant.Grant
	// Problem is why no check can use it; empty when one can. It does not say
	// that the permission has ended.
	Problem string `json:"problem,omitempty"`
}

// problem says why no check can use g, or "". again is true for an entry after
// the first one of its host: a check reads the first only.
func problem(g grant.Grant, again bool) string {
	host, _, ok := parseHost(g.Target)
	switch {
	case !ok:
		return "its host is blank or not a host name or address; cops red grant remove --unreadable deletes it"
	case host != g.Target:
		return fmt.Sprintf("its host is not written as %s; cops red grant remove %s deletes every entry of that host", host, host)
	case again:
		return fmt.Sprintf("it is not the first entry of its host; cops red grant remove %s deletes them all", host)
	}
	if err := grant.Validate(g); err != nil {
		return err.Error()
	}
	return ""
}

// unreadable is the flag of remove for entries that no host names, and the
// word a person types to confirm it.
const unreadable = "unreadable"

// grantRemoveFlags are the flags of taking a saved permission away.
type grantRemoveFlags struct {
	set        *flag.FlagSet
	unreadable bool
}

func newGrantRemoveFlags() *grantRemoveFlags {
	f := &grantRemoveFlags{set: flag.NewFlagSet("remove", flag.ContinueOnError)}
	f.set.SetOutput(io.Discard) // its messages repeat what was typed
	f.set.BoolVar(&f.unreadable, unreadable, false, "in place of HOST: delete every entry whose host is blank or not a host name or address")
	return f
}

// parse returns the target, or "" with --unreadable, which stands alone.
func (f *grantRemoveFlags) parse(rest []string) (string, *out.Error) {
	target := ""
	if len(rest) > 0 && rest[0] != "--" && strings.HasPrefix(rest[0], "-") {
		if err := f.set.Parse(rest); err != nil {
			return "", flagError(f.set, len(rest), err)
		}
		target = f.set.Arg(0)
	} else {
		var uerr *out.Error
		if target, uerr = targetThenFlags(f.set, rest, "remove"); uerr != nil {
			return "", uerr
		}
	}
	if f.unreadable == (target != "" || f.set.NArg() > 0) {
		return "", out.Usage("give the target first: cops red grant remove HOST; or --unreadable alone")
	}
	return target, nil
}

// runRedGrantRemove deletes the saved permission for a target. Removing it
// takes the permission away, so it is person-only too. It takes every entry of
// the host, in whatever form a file edited by hand has it.
func runRedGrantRemove(c call) (Result, *out.Error) {
	f := newGrantRemoveFlags()
	target, uerr := f.parse(c.rest)
	if uerr != nil {
		return Result{}, uerr
	}
	if perr := refuseAgent(c, Key{Scope: "grant", Verb: "remove"}); perr != nil {
		return Result{}, perr
	}
	word, question := unreadable, grantRemoveUnreadableQuestion
	match := func(t string) bool { _, _, ok := parseHost(t); return !ok }
	if !f.unreadable {
		host, _, ok := parseHost(target)
		if !ok {
			return Result{}, out.Usage("the target is not one host name or address; give it without a scheme, a port, a path or a range")
		}
		word, question = host, grantRemoveQuestion(host)
		match = func(t string) bool { h, _, ok := parseHost(t); return ok && h == host }
	}
	if !c.confirm(word, question) {
		return Result{}, out.NeedsPerson("not confirmed, so nothing was removed")
	}
	dir, herr := homeDir()
	if herr != nil {
		return Result{}, herr
	}
	removed, err := grant.Open(dir).RemoveFunc(match)
	if err != nil {
		return Result{}, homeErr(err)
	}
	none, done := "there is no saved permission for "+word, "removed the saved permission for "+word+"\n"
	if f.unreadable {
		none, done = "every saved permission has a host cops can read", "removed every saved permission without a host cops can read\n"
	}
	if !removed {
		return Result{}, out.Errf(out.ExitNotFound, "NOT_FOUND", "run cops red grant list to see the saved permissions", "%s", none)
	}
	return Result{Data: map[string]any{"removed": word}, Text: done}, nil
}

// homeDir is cops's folder, or the HOME error.
func homeDir() (string, *out.Error) {
	dir, err := home.Dir()
	if err != nil {
		return "", homeErr(err)
	}
	return dir, nil
}

// targetThenFlags reads the target as the first word, then the flags after
// it. The verb names the command in its errors.
func targetThenFlags(set *flag.FlagSet, rest []string, verb string) (string, *out.Error) {
	set.SetOutput(io.Discard)
	typed := len(rest)
	rest = trimDashDash(rest)
	if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
		return "", out.Usage("give the target first: cops red grant %s HOST", verb)
	}
	if err := set.Parse(rest[1:]); err != nil {
		return "", flagError(set, typed, err)
	}
	if set.NArg() > 0 {
		return "", out.Usage("more than one target; give one")
	}
	return rest[0], nil
}

// trimDashDash drops a leading "--" that marks the end of the flags.
func trimDashDash(rest []string) []string {
	if len(rest) > 0 && rest[0] == "--" {
		return rest[1:]
	}
	return rest
}

// parseUntil reads an authorisation end date (YYYY-MM-DD, UTC) and returns
// the first instant no longer allowed: the start of the day after, so the
// whole named day is still inside the authorisation.
func parseUntil(s string) (time.Time, error) {
	d, err := time.Parse("2006-01-02", strings.TrimSpace(s))
	if err != nil {
		return time.Time{}, err
	}
	return d.AddDate(0, 0, 1), nil
}

// scopeOf reads the egress scope. A --scope value is a comma list of
// addresses and CIDRs; with none, cops pins the target's own addresses, so
// the saved scope is exact and a later address change does not silently widen
// it.
func scopeOf(scope, host string) ([]string, *out.Error) {
	if strings.TrimSpace(scope) != "" {
		var ss []string
		for _, s := range strings.Split(scope, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if _, err := grant.ParsePrefix(s); err != nil {
				return nil, out.Usage("--scope entry %q is not an address or a CIDR", s)
			}
			ss = append(ss, s)
		}
		if len(ss) == 0 {
			return nil, out.Usage("--scope is empty; give the addresses and CIDRs a check may reach")
		}
		return ss, nil
	}
	addrs, err := resolveAddrs(host)
	if err != nil || len(addrs) == 0 {
		return nil, out.Usage("cops could not resolve %s to pin an egress scope; give --scope with the addresses or CIDRs you authorise", host)
	}
	ss := make([]string, 0, len(addrs))
	for _, a := range addrs {
		ss = append(ss, a.Unmap().String())
	}
	return ss, nil
}

// resolveAddrs reads the addresses of host, or returns host itself when it is
// already an address.
func resolveAddrs(host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// grantAddQuestion is what cops asks at the terminal before it saves a
// standing permission to test a host. The confirm, like the one-off check's,
// is answered by a person at a terminal; a program with no terminal is refused
// by the agent guard above.
func grantAddQuestion(host string) string {
	return fmt.Sprintf("cops will save a standing permission to test %s: later red checks of this host will run without asking again, inside the saved egress scope.\nSave it only when the host is yours, or its owner allowed this test in writing.", host)
}

// grantRemoveQuestion is what cops asks before it deletes a saved permission.
func grantRemoveQuestion(host string) string {
	return fmt.Sprintf("cops will delete the saved permission for %s: later red checks of this host will ask again.", host)
}

// grantRemoveUnreadableQuestion is the same question for --unreadable. There is
// no host name to type, so it names the word that is taken in its place.
const grantRemoveUnreadableQuestion = "cops will delete every saved permission whose host is blank or not a host name or address. No check uses them.\nThere is no host name to type: type the word " + unreadable + " in its place."

func addText(g grant.Grant) string {
	var b strings.Builder
	if g.Basis == grant.Authorised {
		fmt.Fprintf(&b, "saved: may test %s, authorised until %s", g.Target, g.Until)
		if g.Ref != "" {
			fmt.Fprintf(&b, " (ref %s)", clean(g.Ref))
		}
		b.WriteString("\n")
	} else {
		fmt.Fprintf(&b, "saved: may test %s, marked owned\n", g.Target)
	}
	fmt.Fprintf(&b, "egress scope: %s\n", strings.Join(g.Scope, ", "))
	fmt.Fprintf(&b, "level: %s\n", levelText(g))
	return b.String()
}

// levelText names the grant's level for a person: active opts in to the
// proof-only web checks; anything else (empty or passive) is passive.
func levelText(g grant.Grant) string {
	if g.AllowsActive() {
		return "active (proof checks allowed)"
	}
	return "passive"
}

func listText(gs []listedGrant) string {
	if len(gs) == 0 {
		return "no saved permissions\n"
	}
	var b strings.Builder
	for _, g := range gs {
		until := "owned"
		switch {
		case g.Problem != "":
			until = "cannot be used: " + g.Problem
		case g.Basis == grant.Authorised:
			until = "until " + g.Until
		}
		level := "passive"
		if g.AllowsActive() {
			level = "active"
		}
		fmt.Fprintf(&b, "%-30s %-8s %-20s %s\n", clean(g.Target), level, clean(until), clean(strings.Join(g.Scope, ", ")))
	}
	return b.String()
}
