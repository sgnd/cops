package cli

import (
	"slices"
	"strings"
	"testing"
)

// A leaf without a tier would run with no protection at all, so this test
// is the rule that makes adding a command and adding its tier one change.
func TestEveryLeafHasATier(t *testing.T) {
	for _, l := range Leaves() {
		if _, ok := TierOf(l.Key); !ok {
			t.Errorf("%q has no tier row for key %+v", l.Command(), l.Key)
		}
	}
}

// A tier row that no leaf uses is a command that was removed or renamed
// without its row.
func TestEveryTierRowHasALeaf(t *testing.T) {
	used := map[Key]bool{}
	for _, l := range Leaves() {
		used[l.Key] = true
	}
	for k := range tierRows() {
		if !used[k] {
			t.Errorf("tier row %+v matches no leaf", k)
		}
	}
}

// tierOf is the tier of a leaf; a leaf without a row fails the test.
func tierOf(t *testing.T, l Leaf) Tier {
	t.Helper()
	got, ok := TierOf(l.Key)
	if !ok {
		t.Fatalf("%q has no tier", l.Command())
	}
	return got
}

// A verb that writes is never read tier: an agent may run a read-tier
// command without asking anyone.
func TestWriteVerbsAreNeverReadTier(t *testing.T) {
	writes := []string{"add", "create", "edit", "rename", "remove", "install", "uninstall",
		"start", "stop", "set", "import", "update"}
	for _, l := range Leaves() {
		if slices.Contains(writes, l.Key.Verb) && tierOf(t, l) == TierRead {
			t.Errorf("%q writes but is read tier", l.Command())
		}
	}
}

// Remove cannot be undone, so it is at least dangerous.
func TestRemoveIsAtLeastDangerous(t *testing.T) {
	for _, l := range Leaves() {
		switch l.Key.Verb {
		case "remove":
			if got := tierOf(t, l); got < TierDangerous {
				t.Errorf("%q tier = %v, want dangerous or stricter", l.Command(), got)
			}
		}
	}
}

// A verb that only looks is read tier, so an agent can always look.
func TestLookingVerbsAreReadTier(t *testing.T) {
	for _, l := range Leaves() {
		switch l.Key.Verb {
		case "list", "get", "version", "schema", "status", "doctor":
			if got := tierOf(t, l); got != TierRead {
				t.Errorf("%q tier = %v, want read", l.Command(), got)
			}
		}
	}
}

// Showing a credential can reveal its secret. Only the list of names is
// read tier.
func TestCredentialLeavesAreNotReadTierExceptList(t *testing.T) {
	n := 0
	for _, l := range Leaves() {
		if l.Key.Scope != "credential" {
			continue
		}
		n++
		if l.Key.Verb != "list" && tierOf(t, l) == TierRead {
			t.Errorf("%q is read tier; only credential list may be", l.Command())
		}
	}
	if n == 0 {
		t.Fatal("no credential leaf in the table")
	}
}

// belowSafety is every key an agent may run without a person's yes: read,
// change and dangerous tier. It is decided here, by hand, on purpose. Any
// other leaf must be safety or stricter, so a new noun, verb or area fails
// until someone decides its tier and adds it here.
var belowSafety = map[string]bool{
	// Built-ins.
	"test": true, "export": true,
	"list": true, "version": true, "schema": true, "status": true, "doctor": true,
	// Blue: what is on this machine, and every type's provider verbs (the
	// target, not the gate).
	"blue check":    true,
	"blue TYPE add": true, "blue TYPE edit": true, "blue TYPE rename": true, "blue TYPE list": true,
	"blue TYPE show": true, "blue TYPE test": true, "blue TYPE check": true, "blue TYPE remove": true,
	// Red: no check of an unsaved target, and no grant add: those give the
	// permission to touch a target. Listing grants only reads; removing one
	// takes permission away and cannot be undone (dangerous), but no person's
	// yes is forced by the tier (the handler is person-only on its own).
	"red TYPE rename": true, "red TYPE list": true, "red TYPE show": true,
	"red TYPE test": true, "red TYPE check": true, "red TYPE remove": true,
	"grant list": true, "grant remove": true,
	"project hook install": true, "project hook list": true, "image signature check": true,
	// cops's own nouns.
	"credential add": true, "credential edit": true, "credential rename": true,
	"credential list": true, "credential remove": true,
	"group list": true, "group show": true,
	"policy check": true, "policy list": true, "policy show": true,
	"engine list": true, "engine show": true, "engine test": true,
	"finding list": true, "finding show": true, "finding add": true,
	"waiver list": true, "waiver show": true,
	"report list": true, "report show": true, "report create": true, "report remove": true,
	"config get": true, "config show": true,
	"audit list": true, "audit check": true, "audit export": true,
	"agent skill install": true, "agent mcp stop": true,
}

// allowKey is how belowSafety names a key: a type's scope is its team and "TYPE".
func allowKey(k Key) string {
	scope := k.Scope
	for _, td := range types {
		if td.name == scope && k.Area == "" {
			scope = td.team + " TYPE"
		}
	}
	return strings.Join(slices.DeleteFunc([]string{scope, k.Area, k.Verb}, func(s string) bool { return s == "" }), " ")
}

func TestOnlyAllowedLeavesAreBelowSafety(t *testing.T) {
	used := map[string]bool{}
	for _, l := range Leaves() {
		if tierOf(t, l) >= TierSafety {
			continue
		}
		k := allowKey(l.Key)
		used[k] = true
		if !belowSafety[k] {
			t.Errorf("%q is %v tier; an agent could run it without a person's yes. Make it safety or stricter, or decide it and add %q to belowSafety", l.Command(), tierOf(t, l), k)
		}
	}
	for k := range belowSafety {
		if !used[k] {
			t.Errorf("belowSafety names %q, which is no leaf below safety; remove it", k)
		}
	}
}

// Import can bring waivers, and only a person writes a waiver.
func TestImportIsPersonOnly(t *testing.T) {
	l, ok := leafByCommand("import")
	if !ok {
		t.Fatal("import is missing")
	}
	if got := tierOf(t, l); got != TierPerson {
		t.Errorf("import tier = %v, want person", got)
	}
}

// An agent never waives. Every waiver leaf
// that writes is person-only; the approval window itself is a later row.
func TestWaiverWritesArePersonOnly(t *testing.T) {
	for _, l := range Leaves() {
		if l.Key.Scope != "waiver" {
			continue
		}
		switch l.Key.Verb {
		case "create", "edit", "remove":
			if got, _ := TierOf(l.Key); got != TierPerson {
				t.Errorf("%q tier = %v, want person", l.Command(), got)
			}
		}
	}
}

func TestTierNames(t *testing.T) {
	want := map[Tier]string{
		TierRead: "read", TierChange: "change", TierProtected: "protected",
		TierDangerous: "dangerous", TierSafety: "safety", TierPerson: "person",
	}
	for tier, name := range want {
		if tier.String() != name {
			t.Errorf("Tier(%d) = %q, want %q", int(tier), tier.String(), name)
		}
	}
	// A tier nobody set is none of them.
	var unset Tier
	if unset.String() != "unknown" {
		t.Errorf("a tier that is not set = %q, want unknown", unset.String())
	}
}

// Taking a check off (a git hook, a skill's guard)
// weakens cops's own checks, so it is never below safety.
func TestRemovingACheckIsAtLeastSafety(t *testing.T) {
	n := 0
	for _, l := range Leaves() {
		if l.Key.Verb != "uninstall" {
			continue
		}
		n++
		if got := tierOf(t, l); got < TierSafety {
			t.Errorf("%q takes a check off but is %v tier, want safety or stricter", l.Command(), got)
		}
	}
	if n < 2 {
		t.Fatalf("only %d uninstall leaves found; the rule matches too little", n)
	}
}

// A red check of a target nobody gave permission for is person-only, and so
// is nothing an agent can arrange: an entry that carries the permission is
// safety tier or stricter to write.
func TestAnAgentCannotGiveItselfARedTarget(t *testing.T) {
	for path, least := range map[string]Tier{
		"red check": TierPerson, "red grant add": TierSafety, "red grant remove": TierDangerous,
	} {
		l, ok := leafByCommand(path)
		if !ok {
			t.Fatalf("%q is missing", path)
		}
		if got := tierOf(t, l); got < least {
			t.Errorf("%q tier = %v, want %v or stricter", path, got, least)
		}
	}
}
