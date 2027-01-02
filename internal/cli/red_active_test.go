package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/surface"
	"github.com/sgnd/cops/internal/engine/web"
	"github.com/sgnd/cops/internal/engine/webactive"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/grant"
	"github.com/sgnd/cops/internal/home"
	"github.com/sgnd/cops/internal/out"
	"github.com/sgnd/cops/internal/ratebudget"
)

// recordBudget is a stand-in for the shared request budget: it records the
// rate the seam was built with, so a test can prove the person's --rate reaches
// the budget (where the ceiling is enforced), and refuses every Acquire so a
// run that gets this far sends nothing.
type recordBudget struct{ rate int }

func (recordBudget) Acquire(context.Context, string) (context.Context, func(), error) {
	return nil, func() {}, errNoSend
}
func (recordBudget) Limits() ratebudget.Limits {
	return ratebudget.Limits{Rate: 5, Concurrency: 4, PerTarget: 1, RunTotal: 1, RequestTimeout: time.Second, RunWallClock: time.Second}
}

var errNoSend = errors.New("test budget: send nothing")

// withActiveBudget sets the budget seam for one test and records the rate.
func withActiveBudget(t *testing.T) *int {
	t.Helper()
	got := new(int)
	prev := activeBudget
	activeBudget = func(rate int) webactive.Budget {
		*got = rate
		return recordBudget{rate: rate}
	}
	t.Cleanup(func() { activeBudget = prev })
	return got
}

// saveGrant writes a grant into the test cops folder.
func saveGrant(t *testing.T, g grant.Grant) {
	t.Helper()
	dir, err := home.Dir()
	if err != nil {
		t.Fatal(err)
	}
	if err := grant.Open(dir).Put(g); err != nil {
		t.Fatalf("Put grant: %v", err)
	}
}

func removeGrant(t *testing.T, host string) {
	t.Helper()
	dir, _ := home.Dir()
	_, _ = grant.Open(dir).RemoveFunc(func(t string) bool { return t == host })
}

func activeGrant(host string) grant.Grant {
	return grant.Grant{Target: host, Scope: []string{"127.0.0.1"}, Level: grant.Active, Basis: grant.Owned,
		Granted: time.Now().UTC().Format(time.RFC3339), By: grant.Person}
}

func passiveGrant(host string) grant.Grant {
	g := activeGrant(host)
	g.Level = grant.Passive
	return g
}

// An agent cannot set --active: grant add refuses an agent before it writes
// anything, so an agent can never self-grant the active level.
func TestAgentCannotGrantActive(t *testing.T) {
	const host = "agent-active.example"
	removeGrant(t, host)
	_, err := runRedGrantAdd(call{rest: []string{host, "--active"}, agent: true})
	if err == nil || err.Code != "NEEDS_PERSON" {
		t.Fatalf("an agent setting --active: err = %v, want NEEDS_PERSON", err)
	}
	if _, found, _ := grantFor(host); found {
		t.Error("an agent's --active wrote a grant; it must write nothing")
	}
}

// A person's grant add --active saves an active grant.
func TestPersonGrantsActive(t *testing.T) {
	const host = "person-active.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	_, err := runRedGrantAdd(call{rest: []string{host, "--scope", "127.0.0.1", "--active"}, confirm: yes})
	if err != nil {
		t.Fatalf("grant add --active: %v", err)
	}
	g, found, _ := grantFor(host)
	if !found || !g.AllowsActive() {
		t.Errorf("grant add --active did not save an active grant: found=%v level=%q", found, g.Level)
	}
}

// Active mode with no grant at all refuses before any engine is built.
func TestActiveWithoutGrantRefuses(t *testing.T) {
	const host = "no-grant.example"
	removeGrant(t, host)
	withActiveBudget(t)
	_, err := runRedCheck(call{rest: []string{host, "--mode", "active"}, agent: true})
	if err == nil || err.Code != "NEEDS_PERSON" {
		t.Fatalf("active with no grant: err = %v, want NEEDS_PERSON", err)
	}
}

// Active mode with only a passive grant refuses: a passive grant is not an
// active grant.
func TestActiveWithPassiveGrantRefuses(t *testing.T) {
	const host = "passive-only.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	saveGrant(t, passiveGrant(host))
	withActiveBudget(t)
	_, err := runRedCheck(call{rest: []string{host, "--mode", "active"}, agent: true})
	if err == nil || err.Code != "NEEDS_PERSON" {
		t.Fatalf("active with a passive grant: err = %v, want NEEDS_PERSON", err)
	}
}

// The person's --rate reaches the shared budget, where the ceiling is
// enforced. The engine forwards it and holds no rate of its own.
func TestActiveRateReachesTheBudget(t *testing.T) {
	const host = "rate.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	saveGrant(t, activeGrant(host))
	got := withActiveBudget(t)
	// A run that reaches the budget build has an active grant; the recordBudget
	// sends nothing, so the run is harmless.
	if _, err := runRedCheck(call{rest: []string{host, "--mode", "active", "--rate", "99"}, agent: true}); err != nil {
		t.Fatalf("active run with an active grant: %v", err)
	}
	if *got != 99 {
		t.Errorf("the budget was built with rate %d, want the person's 99 (the budget clamps to the ceiling)", *got)
	}
}

// An active check under an active permission builds every engine with the
// saved scope and nothing wider, and keeps to the kinds asked for.
func TestActiveUnderAnActivePermission(t *testing.T) {
	grantsFile(t, `[{"target":"203.0.113.7","scope":["203.0.113.7"],"level":"active","basis":"owned","granted":"2026-01-01T00:00:00Z","by":"person"}]`)
	got := holdRedEngines(t)
	withActiveBudget(t)
	r, err := runRedCheck(call{rest: []string{"203.0.113.7", "--mode", "active", "--skip", "tls"}, agent: true})
	answer, notes := redAnswer(t, r, err)
	if want := "red: web ok, service ok; left out [tls]; coming soon []"; answer != want {
		t.Errorf("answer = %q, want %q", answer, want)
	}
	for _, want := range []string{
		"red: ran under the saved permission for 203.0.113.7, marked owned",
		"red: active web proof ran proof-only, inside the saved scope and the shared rate budget",
	} {
		if !slices.Contains(notes, want) {
			t.Errorf("notes = %q, want %q among them", notes, want)
		}
	}
	allow := []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}
	want := &redEngines{
		exposure: []exposure.Config{{Allow: allow}},
		web:      []web.Config{{Allow: allow}},
		active:   []webactive.Config{{Allow: allow, Active: true}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the engines got %+v, want only the saved scope: %+v", got, want)
	}
}

// Without a request budget an active check does not run: no engine is built.
func TestActiveWithoutABudgetIsRefused(t *testing.T) {
	grantsFile(t, `[{"target":"203.0.113.7","scope":["203.0.113.7"],"level":"active","basis":"owned","granted":"2026-01-01T00:00:00Z","by":"person"}]`)
	got := holdRedEngines(t)
	prev := activeBudget
	activeBudget = func(int) webactive.Budget { return nil }
	t.Cleanup(func() { activeBudget = prev })
	_, err := runRedCheck(call{rest: []string{"203.0.113.7", "--mode", "active"}, agent: true})
	want := out.Error{Code: "INTERNAL", Message: "the active request budget could not be built", Hint: "report this bug in cops", Exit: out.ExitError}
	if err == nil || *err != want {
		t.Errorf("err = %+v, want %+v", err, want)
	}
	if !reflect.DeepEqual(got, &redEngines{}) {
		t.Errorf("engines were built without a budget: %+v", got)
	}
}

// The budget of an active check has the limits of the active level, and the
// rate the person asked for when it is lower.
func TestActiveBudgetHasTheActiveLimits(t *testing.T) {
	want, ok := ratebudget.LimitsFor(ratebudget.Active)
	if !ok {
		t.Fatal("the active level has no limits")
	}
	for _, rate := range []int{0, 1} {
		if rate > 0 {
			want.Rate = float64(rate)
		}
		b := activeBudget(rate)
		if b == nil {
			t.Fatalf("rate %d: no budget was built", rate)
		}
		if got := b.Limits(); got != want {
			t.Errorf("rate %d: limits = %+v, want %+v", rate, got, want)
		}
	}
}

// --templates and --mode active together are refused by name, before the
// folder is read, a budget is made or an engine is built, with or without an
// active grant.
func TestActiveWithTemplatesIsRefused(t *testing.T) {
	const host = "active-templates.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	built := false
	newExposure = func(c exposure.Config) *exposure.Engine { built = true; return exposure.New(c) }
	t.Cleanup(func() { newExposure = exposure.New })
	rate := withActiveBudget(t)
	*rate = -1
	// The folder does not exist: reading it would give NOT_FOUND.
	args := []string{host, "--mode", "active", "--templates", filepath.Join(t.TempDir(), "nope")}
	for _, granted := range []bool{false, true} {
		if granted {
			saveGrant(t, activeGrant(host))
		}
		_, err := runRedCheck(call{rest: args, agent: true})
		if err == nil || err.Code != "USAGE" || !strings.Contains(err.Message, "--templates") || !strings.Contains(err.Message, "--mode active") {
			t.Errorf("granted %v: err = %v, want USAGE that names both flags", granted, err)
		}
		if built || *rate != -1 {
			t.Errorf("granted %v: an engine or a budget was made for a refused run", granted)
		}
	}
}

// A flag that would do nothing is a usage error that names it, not a run
// without it.
func TestRedCheckRefusesAFlagItWouldDrop(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"rate on a passive check", []string{"--rate", "2"}, "--rate sets the pace"},
		{"rate below zero", []string{"--mode", "active", "--rate", "-1"}, "--rate is below zero"},
		{"templates with no folder", []string{"--templates", ""}, "--templates names no folder"},
		{"active without the web kind", []string{"--mode", "active", "--only", "tls"}, "--mode active checks only the web kind"},
		{"active with web skipped", []string{"--mode", "active", "--skip", "web"}, "--mode active checks only the web kind"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := runRedCheck(call{rest: append([]string{"dropped-flag.example"}, tt.args...), agent: true})
			if err == nil || err.Code != "USAGE" || !strings.Contains(err.Message, tt.want) {
				t.Errorf("err = %v, want USAGE with %q", err, tt.want)
			}
		})
	}
}

// An unknown --mode is a usage error, not a silent passive run.
func TestUnknownModeIsRefused(t *testing.T) {
	for _, mode := range []string{"aggressive", "abrupt", "zealous", "Active", ""} {
		_, err := runRedCheck(call{rest: []string{"x.example", "--mode", mode}, agent: true})
		if err == nil || err.Error() != "USAGE: --mode is passive or active" {
			t.Errorf("--mode %q: err = %v, want USAGE that names the two modes", mode, err)
		}
	}
}

// A red check without a host asks for one.
func TestRedCheckAsksForTheHost(t *testing.T) {
	_, err := runRedCheck(call{agent: true})
	if want := "USAGE: give the host to look at: a name or an address"; err == nil || err.Error() != want {
		t.Errorf("err = %v, want %s", err, want)
	}
}

func yes(string, string) bool { return true }

// TestGrantAddAsksButAPersonLikeCallerPasses pins today's TRUE behaviour, not
// the goal: grant add's only gate is the agent bool plus a confirm. A caller
// that is not marked as an agent and answers the confirm true is
// indistinguishable from a person (a program that allocates a pty achieves
// exactly this), and it still saves the grant. This test must go red the day
// someone believes they closed that gap without adding an un-fakeable,
// OS-level person check: if the add then still passes here, the gate did not
// really change.
func TestGrantAddAsksButAPersonLikeCallerPasses(t *testing.T) {
	const host = "person-like-add.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	asked := false
	confirm := func(string, string) bool { asked = true; return true }
	_, err := runRedGrantAdd(call{rest: []string{host, "--scope", "127.0.0.1"}, agent: false, confirm: confirm})
	if err != nil {
		t.Fatalf("a person-like caller that confirms true: err = %v, want a saved grant", err)
	}
	if !asked {
		t.Error("grant add did not ask at the terminal; the confirm must be called")
	}
	if _, found, _ := grantFor(host); !found {
		t.Error("grant add did not save the grant for a confirming, non-agent caller")
	}
}

// TestGrantRemoveAsksButAPersonLikeCallerPasses is the same honest limit for
// remove: a non-agent caller that confirms true can still delete a grant.
func TestGrantRemoveAsksButAPersonLikeCallerPasses(t *testing.T) {
	const host = "person-like-remove.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	saveGrant(t, passiveGrant(host))
	asked := false
	confirm := func(string, string) bool { asked = true; return true }
	_, err := runRedGrantRemove(call{rest: []string{host}, agent: false, confirm: confirm})
	if err != nil {
		t.Fatalf("a person-like caller that confirms true: err = %v, want the grant removed", err)
	}
	if !asked {
		t.Error("grant remove did not ask at the terminal; the confirm must be called")
	}
	if _, found, _ := grantFor(host); found {
		t.Error("grant remove did not delete the grant for a confirming, non-agent caller")
	}
}

// TestGrantAddRefusesWhenNotConfirmed: a person-like caller that answers the
// confirm no saves nothing, like the one-off check.
func TestGrantAddRefusesWhenNotConfirmed(t *testing.T) {
	const host = "unconfirmed-add.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	no := func(string, string) bool { return false }
	_, err := runRedGrantAdd(call{rest: []string{host, "--scope", "127.0.0.1"}, agent: false, confirm: no})
	if err == nil || err.Code != "NEEDS_PERSON" {
		t.Fatalf("add with a no answer: err = %v, want NEEDS_PERSON", err)
	}
	if _, found, _ := grantFor(host); found {
		t.Error("a declined confirm still saved the grant")
	}
}

// TestGrantRemoveRefusesWhenNotConfirmed: a declined confirm removes nothing.
func TestGrantRemoveRefusesWhenNotConfirmed(t *testing.T) {
	const host = "unconfirmed-remove.example"
	removeGrant(t, host)
	t.Cleanup(func() { removeGrant(t, host) })
	saveGrant(t, passiveGrant(host))
	no := func(string, string) bool { return false }
	_, err := runRedGrantRemove(call{rest: []string{host}, agent: false, confirm: no})
	if err == nil || err.Code != "NEEDS_PERSON" {
		t.Fatalf("remove with a no answer: err = %v, want NEEDS_PERSON", err)
	}
	if _, found, _ := grantFor(host); !found {
		t.Error("a declined confirm still removed the grant")
	}
}

// For a program too, a list names what is wrong with an entry no check can
// use. Such an entry can be removed.
func TestGrantListShowsWhatIsWrong(t *testing.T) {
	grantsFile(t, `[{"target":"192.0.2.3","scope":["192.0.2.3"],"basis":"","until":"2999-01-01T00:00:00Z","by":"person"},
{"target":"192.0.2.4","scope":["192.0.2.4"],"basis":"owned","by":"person"}]`)
	r, err := runRedGrantList(call{agent: true})
	if err != nil {
		t.Fatal(err)
	}
	b, merr := json.Marshal(r.Data)
	wantJSON := `{"grants":[{"target":"192.0.2.3","scope":["192.0.2.3"],"basis":"","until":"2999-01-01T00:00:00Z","granted":"","by":"person","problem":"a grant is owned or authorised, not \"\""},` +
		`{"target":"192.0.2.4","scope":["192.0.2.4"],"basis":"owned","granted":"","by":"person"}]}`
	if merr != nil || string(b) != wantJSON {
		t.Errorf("data = %s (%v), want %s", b, merr, wantJSON)
	}
	if _, err := runRedGrantRemove(call{rest: []string{"192.0.2.3"}, confirm: yes}); err != nil {
		t.Errorf("remove: %v", err)
	}
	if _, found, err := grantFor("192.0.2.3"); found || err != nil {
		t.Errorf("after remove: found %v, err %v; want none", found, err)
	}
}

// editedGrants is a file edited by hand: only the first entry of b.example and
// the one of d.example can be used.
const editedGrants = `[
{"target":"","scope":["192.0.2.1"],"basis":"owned","by":"person"},
{"target":"Example.com","scope":["192.0.2.2"],"basis":"owned","by":"person"},
{"target":"b.example","scope":["192.0.2.3"],"basis":"owned","by":"person"},
{"target":"b.example","scope":["192.0.2.4"],"basis":"owned","by":"person"},
{"target":"d.example","scope":["192.0.2.7"],"basis":"owned","by":"person"},
{"target":"example.com","scope":["192.0.2.5"],"basis":"","by":"person"},
{"target":"example.com.","scope":["192.0.2.8"],"basis":"owned","by":"person"},
{"target":"https://c.example","scope":["192.0.2.6"],"basis":"owned","by":"person"}]`

// A list names every entry that no check uses, and how to delete one whose
// host is the trouble.
func TestGrantListNamesEveryEntryNoCheckUses(t *testing.T) {
	const noHost = "its host is blank or not a host name or address; delete the entry from grants.json in ~/.cops (or the folder COPS_HOME names)"
	grantsFile(t, editedGrants)
	r, err := runRedGrantList(call{agent: true})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, g := range r.Data.(map[string]any)["grants"].([]listedGrant) {
		got = append(got, g.Scope[0]+" "+g.Problem)
	}
	want := []string{
		"192.0.2.1 " + noHost,
		"192.0.2.2 its host is not written as example.com; cops red grant remove example.com deletes every entry of that host",
		"192.0.2.3 ",
		"192.0.2.4 it is not the first entry of its host; cops red grant remove b.example deletes them all",
		"192.0.2.7 ",
		`192.0.2.5 a grant is owned or authorised, not ""`,
		"192.0.2.8 its host is not written as example.com; cops red grant remove example.com deletes every entry of that host",
		"192.0.2.6 " + noHost,
	}
	if !slices.Equal(got, want) {
		t.Errorf("list =\n%q\nwant\n%q", got, want)
	}
}

// Remove takes every entry of a host, in each form it is written in, and keeps
// all others. The question and the answer say how many when there is more than
// one.
func TestGrantRemoveOfEntriesEditedByHand(t *testing.T) {
	for _, tt := range []struct {
		name, host, what string
		left             []string
	}{
		{"another form", "example.com", "3 saved permissions", []string{"192.0.2.1", "192.0.2.3", "192.0.2.4", "192.0.2.7", "192.0.2.6"}},
		{"two entries", "b.example", "2 saved permissions", []string{"192.0.2.1", "192.0.2.2", "192.0.2.7", "192.0.2.5", "192.0.2.8", "192.0.2.6"}},
		{"one entry", "d.example", "the saved permission", []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.8", "192.0.2.6"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			grantsFile(t, editedGrants)
			left := func() []string {
				r, err := runRedGrantList(call{agent: true})
				if err != nil {
					t.Fatal(err)
				}
				var ss []string
				for _, g := range r.Data.(map[string]any)["grants"].([]listedGrant) {
					ss = append(ss, g.Scope[0])
				}
				return ss
			}
			if _, err := runRedGrantRemove(call{rest: []string{tt.host}, agent: true, confirm: yes}); err == nil || err.Code != "NEEDS_PERSON" {
				t.Errorf("an agent: err = %v, want NEEDS_PERSON", err)
			}
			host, question := "", ""
			no := func(h, q string) bool { host, question = h, q; return false }
			if _, err := runRedGrantRemove(call{rest: []string{tt.host}, confirm: no}); errText(err) != "NEEDS_PERSON: not confirmed, so nothing was removed" {
				t.Errorf("a person says no: err = %q", errText(err))
			}
			if want := "cops will delete " + tt.what + " for " + tt.host + ": later red checks of this host will ask again."; host != tt.host || question != want {
				t.Errorf("asked about %q: %q, want %q", host, question, want)
			}
			if got := left(); len(got) != 8 {
				t.Fatalf("without a yes %q are left, want all eight", got)
			}
			r, err := runRedGrantRemove(call{rest: []string{tt.host}, confirm: yes})
			if want := "removed " + tt.what + " for " + tt.host + "\n"; err != nil || r.Text != want {
				t.Errorf("text = %q, err = %q; want %q", r.Text, errText(err), want)
			}
			if got := left(); !slices.Equal(got, tt.left) {
				t.Errorf("left = %q, want %q", got, tt.left)
			}
		})
	}
}

// A permission that could not be removed is an error of the cops folder. The
// answer never says that there is none. A folder stands where the lockfile goes.
func TestGrantRemoveThatCannotWrite(t *testing.T) {
	grantsFile(t, twoGrants)
	if err := os.Mkdir(filepath.Join(os.Getenv("COPS_HOME"), "grants.json.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := runRedGrantRemove(call{rest: []string{"192.0.2.1"}, confirm: yes})
	if err == nil || err.Code != "HOME" || strings.Contains(err.Message, "no saved permission") {
		t.Errorf("err = %v, want HOME", err)
	}
	if _, found, err := grantFor("192.0.2.1"); !found || err != nil {
		t.Errorf("after it: found %v, err %v; want the permission", found, err)
	}
}

// The last day --until takes is the last whose end can be stored.
func TestGrantAddLastDate(t *testing.T) {
	grantsFile(t, "")
	_, err := runRedGrantAdd(call{rest: []string{"203.0.113.7", "--until", "9999-12-31"}, confirm: yes})
	if want := "USAGE: --until is too late; the last date it takes is 9999-12-30"; err == nil || err.Error() != want {
		t.Errorf("err = %v, want %s", err, want)
	}
	if _, err := runRedGrantAdd(call{rest: []string{"203.0.113.7", "--until", "9999-12-30"}, confirm: yes}); err != nil {
		t.Fatal(err)
	}
	if g, found, err := grantFor("203.0.113.7"); !found || g.Until != "9999-12-31T00:00:00Z" {
		t.Errorf("saved %+v (found %v, err %v), want it to end at 9999-12-31T00:00:00Z", g, found, err)
	}
}

// spentBudget refuses every request as a host that had its share.
type spentBudget struct{ recordBudget }

func (spentBudget) Acquire(context.Context, string) (context.Context, func(), error) {
	return nil, func() {}, ratebudget.ErrTargetBudget
}

// An active check that stops at its limit fails the gate as incomplete and
// says which limit, to an agent too.
func TestAStoppedActiveCheckFailsTheGate(t *testing.T) {
	const host = "127.0.0.1"
	saveGrant(t, activeGrant(host))
	t.Cleanup(func() { removeGrant(t, host) })
	prev := activeBudget
	activeBudget = func(int) webactive.Budget { return spentBudget{} }
	t.Cleanup(func() { activeBudget = prev })
	r, err := runRedCheck(call{rest: []string{host, "--mode", "active", "--only", "web"}, agent: true})
	if err != nil {
		t.Fatal(err)
	}
	d, ok := r.Data.(checkData)
	if !ok || r.Exit != out.ExitGateFailed || !slices.Contains(d.Gate.FailedRules, "kind-incomplete") {
		t.Fatalf("exit %d, answer %+v; want the gate to fail with kind-incomplete", r.Exit, r.Data)
	}
	if !strings.Contains(r.Text, "web: not complete: the active checks stopped before the end, at the limit of 2000 requests to one host") {
		t.Errorf("the answer does not name the limit:\n%s", r.Text)
	}
}

// An agent may run the active checks under a saved active permission, so no
// document says that it is refused.
func TestDocsSayWhoMayRunTheActiveChecks(t *testing.T) {
	for _, file := range []string{"../../README.md", "../../docs/plan.md"} {
		text := readFile(t, file)
		for _, wrong := range []string{"and an agent is refused", "opt-in and person-only", "built and person-only", "an agent with no terminal never carries it"} {
			if strings.Contains(text, wrong) {
				t.Errorf("%s says %q, which the code does not do", file, wrong)
			}
		}
	}
}

// testHost is an address of the range kept for documents: no machine has it.
const testHost = "203.0.113.7"

// grantsFile gives the test a cops folder of its own, in which text is the
// file of the saved permissions.
func grantsFile(t *testing.T, text string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("COPS_HOME", dir)
	if err := os.WriteFile(filepath.Join(dir, "grants.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// errText is the code and the message of err, or "" without an error.
func errText(err *out.Error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// withSurface records the settings discovery gives its engine. The engine it
// gets instead stops at any address that is not this machine's.
func withSurface(t *testing.T) *[]surface.Config {
	t.Helper()
	got := new([]surface.Config)
	newSurface = func(c surface.Config) *surface.Engine {
		*got = append(*got, c)
		return surface.New(surface.Config{OnlyLoopback: true})
	}
	t.Cleanup(func() { newSurface = surface.New })
	return got
}

// wantDiscovery checks that one discovery ran, held to want.
func wantDiscovery(t *testing.T, r Result, got []surface.Config, want surface.Config) {
	t.Helper()
	if !reflect.DeepEqual(got, []surface.Config{want}) {
		t.Errorf("the engine got %+v, want one with %+v", got, want)
	}
	d, ok := r.Data.(checkData)
	if !ok || d.Team != "red" || len(d.LeftOut) != 0 || len(d.Kinds) != 1 || d.Kinds[0].Kind != finding.KindDomain {
		t.Fatalf("answer = %+v, want the red team and the domain kind alone", r.Data)
	}
	if d.Kinds[0].Reason == engine.ReasonOffline {
		t.Error("discovery was left out as if it may not use the network")
	}
}

// Without a saved permission only a person who says yes lets discovery reach
// another machine. An agent is refused, also when there is a person to ask.
func TestRedDiscoverOfAnotherMachineNeedsAPerson(t *testing.T) {
	const needsPerson = "NEEDS_PERSON: discovering another domain's surface needs a person: save a scoped permission with cops red grant add, or run this at a terminal"
	for _, tt := range []struct {
		name   string
		agent  bool
		answer string // of the person; "" is no person to ask
		asked  bool
		want   string
	}{
		{"an agent", true, "", false, needsPerson},
		{"an agent beside a person", true, "yes", false, needsPerson},
		{"no terminal", false, "", false, needsPerson},
		{"a person says no", false, "no", true, "NEEDS_PERSON: not confirmed, so nothing was sent"},
		{"a person says yes", false, "yes", true, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			grantsFile(t, "")
			got := withSurface(t)
			c := call{rest: []string{testHost}, agent: tt.agent}
			asked, host, question := false, "", ""
			if tt.answer != "" {
				c.confirm = func(h, q string) bool {
					asked, host, question = true, h, q
					return tt.answer == "yes"
				}
			}
			r, err := runRedDiscover(c)
			if errText(err) != tt.want || asked != tt.asked {
				t.Fatalf("err = %q, asked %v; want %q, %v", errText(err), asked, tt.want, tt.asked)
			}
			if asked && (host != testHost || !strings.HasPrefix(question, "cops will resolve "+testHost+", open one connection to read its TLS certificate") ||
				!strings.HasSuffix(question, "\nGo on only when the domain is yours, or its owner allowed this in writing.")) {
				t.Errorf("asked about %q: %q", host, question)
			}
			if tt.want != "" {
				if len(*got) != 0 {
					t.Error("an engine was made for a refused run")
				}
				return
			}
			wantDiscovery(t, r, *got, surface.Config{ScopeToTarget: true})
		})
	}
}

// A saved permission lets an agent discover inside its scope. One that ended,
// that allows nothing or that cannot be read does not.
func TestRedDiscoverUnderAGrant(t *testing.T) {
	for _, tt := range []struct {
		name, file, want string
	}{
		{"owned", `[{"target":"203.0.113.7","scope":["203.0.113.0/28"],"basis":"owned","by":"person"}]`, ""},
		{"ended", `[{"target":"203.0.113.7","scope":["203.0.113.7"],"basis":"authorised","until":"2020-01-02T00:00:00Z","by":"person"}]`,
			"NEEDS_PERSON: the saved permission for 203.0.113.7 ended on 2020-01-02T00:00:00Z; a person must authorise it again before discovery"},
		{"no scope", `[{"target":"203.0.113.7","scope":[],"basis":"owned","by":"person"}]`,
			"NEEDS_PERSON: the saved permission for 203.0.113.7 allows no address; a person must set its scope again"},
		{"unknown basis", `[{"target":"203.0.113.7","scope":["203.0.113.7"],"basis":"authorized","until":"2999-01-01T00:00:00Z","by":"person"}]`,
			`NEEDS_PERSON: the saved permission for 203.0.113.7 cannot be used: a grant is owned or authorised, not "authorized"; a person must save it again with cops red grant add`},
		{"damaged file", `{`, "HOME: the grants file in the cops folder is not the JSON cops wrote"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			grantsFile(t, tt.file)
			got := withSurface(t)
			r, err := runRedDiscover(call{rest: []string{testHost}, agent: true})
			if errText(err) != tt.want {
				t.Fatalf("err = %q, want %q", errText(err), tt.want)
			}
			if tt.want != "" {
				if len(*got) != 0 {
					t.Error("an engine was made for a refused run")
				}
				return
			}
			wantDiscovery(t, r, *got, surface.Config{Allow: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/28")}})
			if want := "note: red: ran under the saved permission for 203.0.113.7, marked owned\n"; !strings.Contains(r.Text, want) {
				t.Errorf("the answer does not say %q:\n%s", want, r.Text)
			}
		})
	}
}

// This machine itself needs no yes, and discovery is held to it.
func TestRedDiscoverOfThisMachine(t *testing.T) {
	got := withSurface(t)
	r, err := runRedDiscover(call{rest: []string{"127.0.0.1"}, agent: true})
	if err != nil {
		t.Fatal(err)
	}
	wantDiscovery(t, r, *got, surface.Config{OnlyLoopback: true})
}

func TestRedDiscoverUsageErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"flag", []string{testHost, "--timeout", "0s"}, "USAGE: --timeout is not above zero"},
		{"kinds", []string{testHost, "--skip", "domain"}, "USAGE: --only and --skip leave nothing to check"},
		{"no target", nil, "USAGE: give the domain to discover: a name or an address"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := runRedDiscover(call{rest: tt.args, agent: true}); errText(err) != tt.want {
				t.Errorf("err = %q, want %q", errText(err), tt.want)
			}
		})
	}
}

// What a person typed is what is saved, and what the answer says.
func TestGrantAddSavesWhatWasTyped(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want grant.Grant
		text string
	}{
		{"owned", []string{testHost},
			grant.Grant{Scope: []string{testHost}, Basis: grant.Owned},
			"saved: may test 203.0.113.7, marked owned\negress scope: 203.0.113.7\nlevel: passive\n"},
		// The named day is still allowed, so the end is the start of the next.
		{"authorised with a reference", []string{"--", testHost, "--until", "2031-01-31", "--ref", " T-1 ", "--scope", "203.0.113.7, ,198.51.100.0/24,"},
			grant.Grant{Scope: []string{testHost, "198.51.100.0/24"}, Basis: grant.Authorised, Until: "2031-02-01T00:00:00Z", Ref: "T-1"},
			"saved: may test 203.0.113.7, authorised until 2031-02-01T00:00:00Z (ref T-1)\negress scope: 203.0.113.7, 198.51.100.0/24\nlevel: passive\n"},
		{"authorised and active", []string{testHost, "--until", "2031-01-31", "--active"},
			grant.Grant{Scope: []string{testHost}, Basis: grant.Authorised, Until: "2031-02-01T00:00:00Z", Level: grant.Active},
			"saved: may test 203.0.113.7, authorised until 2031-02-01T00:00:00Z\negress scope: 203.0.113.7\nlevel: active (proof checks allowed)\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			grantsFile(t, "")
			r, err := runRedGrantAdd(call{rest: tt.args, confirm: yes})
			if err != nil {
				t.Fatal(err)
			}
			saved, found, _ := grantFor(testHost)
			if !found || !reflect.DeepEqual(r.Data, saved) {
				t.Fatalf("saved %+v, answered %+v", saved, r.Data)
			}
			if _, err := time.Parse(time.RFC3339, saved.Granted); err != nil {
				t.Errorf("the time it was saved: %v", err)
			}
			saved.Granted = ""
			tt.want.Target, tt.want.By = testHost, "person"
			if !reflect.DeepEqual(saved, tt.want) {
				t.Errorf("saved %+v, want %+v", saved, tt.want)
			}
			if r.Text != tt.text {
				t.Errorf("text = %q, want %q", r.Text, tt.text)
			}
		})
	}
}

// Without --scope the addresses a name has now are saved.
func TestGrantAddSavesTheAddressesOfAName(t *testing.T) {
	grantsFile(t, "")
	if _, err := runRedGrantAdd(call{rest: []string{"localhost"}, confirm: yes}); err != nil {
		t.Fatal(err)
	}
	g, _, _ := grantFor("localhost")
	if len(g.Scope) == 0 {
		t.Fatal("no address was saved")
	}
	for _, s := range g.Scope {
		if a, err := netip.ParseAddr(s); err != nil || !a.IsLoopback() {
			t.Errorf("saved %q for localhost, want an address of this machine", s)
		}
	}
}

// A name without an address saves nothing. The resolver here has no name
// server to ask, so the test sends nothing.
func TestGrantAddOfANameWithoutAnAddress(t *testing.T) {
	grantsFile(t, "")
	prev := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errNoSend }}
	t.Cleanup(func() { net.DefaultResolver = prev })
	_, err := runRedGrantAdd(call{rest: []string{"no-address.example"}, confirm: yes})
	if want := "USAGE: cops could not resolve no-address.example to pin an egress scope; give --scope with the addresses or CIDRs you authorise"; errText(err) != want {
		t.Errorf("err = %q, want %q", errText(err), want)
	}
	if _, found, _ := grantFor("no-address.example"); found {
		t.Error("a permission without an address was saved")
	}
}

func TestGrantAddRefusesWhatItCannotRead(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"date", []string{testHost, "--until", "31-01-2031"}, "--until is not a date of the form YYYY-MM-DD"},
		{"reference without a date", []string{testHost, "--ref", "T-1"}, "--ref is for an authorisation; give --until as well, or leave both out for a target you own"},
		{"scope", []string{testHost, "--scope", "203.0.113.7,nope"}, `--scope entry "nope" is not an address or a CIDR`},
		{"empty scope", []string{testHost, "--scope", " , "}, "--scope is empty; give the addresses and CIDRs a check may reach"},
		{"no target", nil, "give the target first: cops red grant add HOST"},
		{"flag before the target", []string{"--active", testHost}, "give the target first: cops red grant add HOST"},
		{"two targets", []string{testHost, "203.0.113.8"}, "more than one target; give one"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			grantsFile(t, "")
			if _, err := runRedGrantAdd(call{rest: tt.args, confirm: yes}); errText(err) != "USAGE: "+tt.want {
				t.Errorf("err = %q, want USAGE: %s", errText(err), tt.want)
			}
			if _, found, _ := grantFor(testHost); found {
				t.Error("a permission was saved")
			}
		})
	}
}

// The person is asked about the host that is saved or removed, by name.
func TestGrantQuestionsNameTheHost(t *testing.T) {
	for _, tt := range []struct {
		name string
		run  handler
		want string
	}{
		{"add", runRedGrantAdd, "cops will save a standing permission to test example.com: later red checks of this host will run without asking again, inside the saved egress scope.\nSave it only when the host is yours, or its owner allowed this test in writing."},
		{"remove", runRedGrantRemove, "cops will delete the saved permission for example.com: later red checks of this host will ask again."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			grantsFile(t, "")
			var host, question string
			_, _ = tt.run(call{rest: []string{"Example.COM"}, confirm: func(h, q string) bool { host, question = h, q; return false }})
			if host != "example.com" || question != tt.want {
				t.Errorf("asked about %q: %q, want %q", host, question, tt.want)
			}
		})
	}
}

// A cops folder that is not known, and a damaged file of permissions, are
// errors. Neither reads as no permission, or as done.
func TestGrantCommandsNeedAFolderTheyCanRead(t *testing.T) {
	for _, tt := range []struct {
		name string
		run  handler
		args []string
	}{
		{"add", runRedGrantAdd, []string{testHost}},
		{"list", runRedGrantList, nil},
		{"remove", runRedGrantRemove, []string{testHost}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			grantsFile(t, "{")
			asked := false
			_, err := tt.run(call{rest: tt.args, confirm: func(string, string) bool { asked = true; return true }})
			if tt.name == "remove" && asked {
				t.Error("a person was asked to remove from a file that cannot be read")
			}
			if want := "HOME: the grants file in the cops folder is not the JSON cops wrote"; errText(err) != want {
				t.Errorf("damaged file: err = %q, want %q", errText(err), want)
			}
			t.Setenv("COPS_HOME", "not-absolute")
			_, err = tt.run(call{rest: tt.args, confirm: yes})
			if want := "HOME: COPS_HOME is not an absolute path"; errText(err) != want {
				t.Errorf("no folder: err = %q, want %q", errText(err), want)
			}
		})
	}
}

const twoGrants = `[
{"target":"192.0.2.1","scope":["192.0.2.1"],"basis":"owned","by":"person"},
{"target":"192.0.2.2","scope":["192.0.2.2","198.51.100.0/24"],"level":"active","basis":"authorised","until":"2031-02-01T00:00:00Z","by":"person"}]`

func TestGrantList(t *testing.T) {
	grantsFile(t, "")
	for _, args := range [][]string{nil, {"--"}} {
		r, err := runRedGrantList(call{rest: args, agent: true})
		if err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		// A list, never null, for the program that reads it.
		if b, err := json.Marshal(r.Data); err != nil || string(b) != `{"grants":[]}` {
			t.Errorf("%q: data = %s, %v", args, b, err)
		}
		if r.Text != "no saved permissions\n" {
			t.Errorf("%q: text = %q", args, r.Text)
		}
	}

	grantsFile(t, twoGrants)
	r, err := runRedGrantList(call{agent: true})
	if err != nil {
		t.Fatal(err)
	}
	want := "192.0.2.1                      passive  owned                192.0.2.1\n" +
		"192.0.2.2                      active   until 2031-02-01T00:00:00Z 192.0.2.2, 198.51.100.0/24\n"
	if r.Text != want {
		t.Errorf("text =\n%swant\n%s", r.Text, want)
	}

	// An entry without a valid basis is not shown as owned.
	grantsFile(t, `[{"target":"192.0.2.3","scope":["192.0.2.3"],"basis":"","until":"2031-02-01T00:00:00Z","by":"person"}]`)
	r, err = runRedGrantList(call{agent: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := "192.0.2.3                      passive  cannot be used: a grant is owned or authorised, not \"\" 192.0.2.3\n"; r.Text != want {
		t.Errorf("text =\n%swant\n%s", r.Text, want)
	}

	for _, args := range [][]string{{"192.0.2.1"}, {""}} {
		if _, err := runRedGrantList(call{rest: args, agent: true}); errText(err) != "USAGE: list takes no target" {
			t.Errorf("%q: err = %q, want a usage error", args, errText(err))
		}
	}
}

// Remove takes one permission away, for a person only.
func TestGrantRemove(t *testing.T) {
	grantsFile(t, twoGrants)
	asked := false
	_, err := runRedGrantRemove(call{rest: []string{"192.0.2.1"}, agent: true, confirm: func(string, string) bool { asked = true; return true }})
	if want := "NEEDS_PERSON: removing a permission is a person's decision; an agent cannot do it. Run this at a terminal"; errText(err) != want || asked {
		t.Errorf("an agent: err = %q, asked %v; want %q and no question", errText(err), asked, want)
	}
	if _, found, _ := grantFor("192.0.2.1"); !found {
		t.Fatal("an agent removed a permission")
	}

	r, err := runRedGrantRemove(call{rest: []string{"--", "192.0.2.1"}, confirm: yes})
	if err != nil || r.Text != "removed the saved permission for 192.0.2.1\n" {
		t.Errorf("a person: text = %q, err = %q", r.Text, errText(err))
	}
	if _, found, _ := grantFor("192.0.2.1"); found {
		t.Error("the permission is still there")
	}
	if _, found, _ := grantFor("192.0.2.2"); !found {
		t.Error("the permission of another host is gone")
	}

	_, err = runRedGrantRemove(call{rest: []string{"192.0.2.1"}, confirm: yes})
	if want := "NOT_FOUND: there is no saved permission for 192.0.2.1"; errText(err) != want {
		t.Fatalf("a second time: err = %q, want %q", errText(err), want)
	}
	if err.Exit != out.ExitNotFound || err.Hint != "run cops red grant list to see the saved permissions" {
		t.Errorf("a second time: exit %d, hint %q", err.Exit, err.Hint)
	}
}

// Package flag prints its errors with the word that was typed, which may be a
// secret in the wrong place. It prints nothing here.
func TestGrantFlagErrorsPrintNothing(t *testing.T) {
	var printed bytes.Buffer
	set := flag.NewFlagSet("remove", flag.ContinueOnError)
	set.SetOutput(&printed)
	if _, err := targetThenFlags(set, []string{testHost, "--hunter2hunter2"}, "remove"); err == nil || err.Code != "USAGE" {
		t.Errorf("err = %q, want a usage error", errText(err))
	}
	if printed.Len() != 0 {
		t.Errorf("printed %q", printed.String())
	}
}
