package grant

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// a valid owned grant for a loopback scope, for the tests that need one.
func ownedGrant(target string, scope ...string) Grant {
	if len(scope) == 0 {
		scope = []string{"127.0.0.1"}
	}
	return Grant{Target: target, Scope: scope, Basis: Owned, Granted: time.Now().UTC().Format(time.RFC3339), By: Person}
}

// remove takes the grants of target away and says whether there were any.
func remove(s *Store, target string) (bool, error) {
	n, err := s.RemoveFunc(func(t string) bool { return t == target })
	return n > 0, err
}

// A grant that allows nothing cannot be saved and yields no ranges: an empty
// scope must never read as "reach anything".
func TestGrantFailsClosedWithoutAScope(t *testing.T) {
	s := Open(t.TempDir())
	g := ownedGrant("example.com")
	g.Scope = nil
	if err := s.Put(g); err == nil {
		t.Error("Put saved a grant with no scope")
	}
	if _, err := g.Prefixes(); err == nil {
		t.Error("Prefixes returned ranges for an empty scope")
	}
	// The missing scope is named before a level that is wrong as well.
	g.Level = "root"
	if err := s.Put(g); err != errNoScope {
		t.Errorf("Put with no scope and no such level: err = %v, want %v", err, errNoScope)
	}
	g.Level = ""
	// A scope entry that is not an address or a CIDR is refused too.
	g.Scope = []string{"not-an-address"}
	if _, err := g.Prefixes(); err == nil || err.Error() != `the egress scope entry "not-an-address" is not an address or a CIDR` {
		t.Errorf("Prefixes of an entry that is not an address: err = %v, want it named", err)
	}
	if err := s.Put(g); err == nil {
		t.Error("Put saved a grant whose scope does not parse")
	}
}

// An agent can never create a grant: Put refuses anything not stood behind by
// a person.
func TestGrantCannotBeSavedForAnAgent(t *testing.T) {
	s := Open(t.TempDir())
	g := ownedGrant("example.com")
	for _, by := range []string{"agent", "", "Person", "script"} {
		g.By = by
		if err := s.Put(g); err != errNotPerson {
			t.Errorf("Put of a grant by %q: err = %v, want %v", by, err, errNotPerson)
		}
	}
	if gs, err := s.List(); err != nil || len(gs) != 0 {
		t.Errorf("after the refusals the store holds %v (err %v), want none", gs, err)
	}
}

// An authorised grant stops at its end date; an owned grant does not; a
// damaged or missing date counts as expired.
func TestGrantExpiry(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		g    Grant
		want bool
	}{
		{"owned never expires", Grant{Basis: Owned}, false},
		{"authorised in the future", Grant{Basis: Authorised, Until: now.Add(time.Hour).Format(time.RFC3339)}, false},
		{"authorised in the past", Grant{Basis: Authorised, Until: now.Add(-time.Hour).Format(time.RFC3339)}, true},
		{"authorised exactly at the end", Grant{Basis: Authorised, Until: now.Format(time.RFC3339)}, true},
		{"authorised with no date", Grant{Basis: Authorised, Until: ""}, true},
		{"authorised with a damaged date", Grant{Basis: Authorised, Until: "soon"}, true},
		{"an unknown basis with no date", Grant{Basis: "whatever"}, true},
	}
	for _, c := range cases {
		if got := c.g.Expired(now); got != c.want {
			t.Errorf("%s: Expired = %v, want %v", c.name, got, c.want)
		}
	}
}

// Put, For, List and Remove round-trip, and Put by the same target replaces.
func TestGrantStoreRoundTrip(t *testing.T) {
	s := Open(t.TempDir())
	if gs, err := s.List(); err != nil || len(gs) != 0 {
		t.Fatalf("empty store = %v, %v", gs, err)
	}
	if _, ok, err := s.For("example.com"); ok || err != nil {
		t.Fatalf("For on an empty store = %v, %v", ok, err)
	}
	if err := s.Put(ownedGrant("b.example", "10.0.0.0/24")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ownedGrant("a.example", "192.0.2.5")); err != nil {
		t.Fatal(err)
	}
	gs, err := s.List()
	if err != nil || len(gs) != 2 || gs[0].Target != "a.example" || gs[1].Target != "b.example" {
		t.Fatalf("List = %v, %v, want a.example then b.example", gs, err)
	}
	// Replace b.example's scope.
	if err := s.Put(ownedGrant("b.example", "203.0.113.0/24")); err != nil {
		t.Fatal(err)
	}
	g, ok, err := s.For("b.example")
	if err != nil || !ok || len(g.Scope) != 1 || g.Scope[0] != "203.0.113.0/24" {
		t.Fatalf("For(b.example) = %+v, %v, %v, want the replaced scope", g, ok, err)
	}
	if gs, _ := s.List(); len(gs) != 2 {
		t.Fatalf("after a replace the store holds %d grants, want 2", len(gs))
	}
	ok, err = remove(s, "a.example")
	if err != nil || !ok {
		t.Fatalf("Remove(a.example) = %v, %v", ok, err)
	}
	if ok, _ := remove(s, "a.example"); ok {
		t.Error("Remove reported removing a grant that was gone")
	}
	if gs, _ := s.List(); len(gs) != 1 || gs[0].Target != "b.example" {
		t.Errorf("after Remove the store holds %v, want only b.example", gs)
	}
}

// The permission of one target is never given for another, whatever the order
// of their names.
func TestGrantForGivesOnlyTheTarget(t *testing.T) {
	s := Open(t.TempDir())
	if err := s.Put(ownedGrant("b.example")); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"a.example", "c.example", "b.example.com", ""} {
		if g, ok, err := s.For(target); ok || err != nil {
			t.Errorf("For(%q) = %+v, %v, %v; want none", target, g, ok, err)
		}
	}
}

// The first grant makes the folder. The file holds the grants by target, one
// field on a line, so a person can read it.
func TestGrantFileLayout(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cops")
	s := Open(dir)
	for _, target := range []string{"b.example", "a.example", "c.example"} {
		g := Grant{Target: target, Scope: []string{"192.0.2.5"}, Basis: Owned, Granted: "2026-01-01T00:00:00Z", By: Person}
		if err := s.Put(g); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	entry := func(target string) string {
		return `  {
    "target": "` + target + `",
    "scope": [
      "192.0.2.5"
    ],
    "basis": "owned",
    "granted": "2026-01-01T00:00:00Z",
    "by": "person"
  }`
	}
	want := "[\n" + entry("a.example") + ",\n" + entry("b.example") + ",\n" + entry("c.example") + "\n]\n"
	if string(b) != want {
		t.Errorf("the grants file is\n%s\nwant\n%s", b, want)
	}
}

// List sorts by target, also when the file was put in another order by hand.
// A file with nothing in it is no grants.
func TestGrantListOfAFileEditedByHand(t *testing.T) {
	for _, tt := range []struct {
		name, text string
		want       []string
	}{
		{"another order", `[{"target":"b.example"},{"target":"c.example"},{"target":"a.example"}]`, []string{"a.example", "b.example", "c.example"}},
		{"nothing in it", " \n", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, file), []byte(tt.text), 0o600); err != nil {
				t.Fatal(err)
			}
			gs, err := Open(dir).List()
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, g := range gs {
				got = append(got, g.Target)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("List = %q, want %q", got, tt.want)
			}
		})
	}
}

// Put leaves no older entry of its target, also when a file edited by hand has
// two. Entries of one other target keep their order, so the first stays the
// one that counts.
func TestGrantPutReplacesEveryOldEntry(t *testing.T) {
	dir := t.TempDir()
	const text = `[
{"target":"b.example","scope":["192.0.2.1"],"basis":"owned","by":"person"},
{"target":"b.example","scope":["192.0.2.0/24"],"basis":"owned","by":"person"},
{"target":"a.example","scope":["198.51.100.1"],"basis":"owned","by":"person"},
{"target":"a.example","scope":["198.51.100.0/24"],"basis":"owned","by":"person"}]`
	if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	s := Open(dir)
	list := func() []string {
		gs, err := s.List()
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, g := range gs {
			got = append(got, g.Target+" "+g.Scope[0])
		}
		return got
	}
	if got, want := list(), []string{"a.example 198.51.100.1", "a.example 198.51.100.0/24", "b.example 192.0.2.1", "b.example 192.0.2.0/24"}; !slices.Equal(got, want) {
		t.Errorf("List = %q, want %q", got, want)
	}
	if err := s.Put(ownedGrant("b.example", "192.0.2.9")); err != nil {
		t.Fatal(err)
	}
	if got, want := list(), []string{"a.example 198.51.100.1", "a.example 198.51.100.0/24", "b.example 192.0.2.9"}; !slices.Equal(got, want) {
		t.Errorf("after Put of b.example: List = %q, want %q", got, want)
	}
	if g, ok, err := s.For("a.example"); err != nil || !ok || g.Scope[0] != "198.51.100.1" {
		t.Errorf("For(a.example) = %+v, %v, %v; want the first entry", g, ok, err)
	}
}

// An entry Put would refuse is never given to a check. It can be listed and
// removed.
func TestGrantForRefusesAnEntryThatIsNotValid(t *testing.T) {
	for _, tt := range []struct{ name, entry, want string }{
		{"no basis", `{"target":"a.example","scope":["192.0.2.1"],"until":"2999-01-01T00:00:00Z","by":"person"}`, `a grant is owned or authorised, not ""`},
		{"no date", `{"target":"a.example","scope":["192.0.2.1"],"basis":"authorised","by":"person"}`, "an authorised grant needs an end date"},
		{"no scope", `{"target":"a.example","scope":[],"basis":"owned","by":"person"}`, "a grant must allow at least one address or range"},
		{"no such level", `{"target":"a.example","scope":["192.0.2.1"],"level":"root","basis":"owned","by":"person"}`, "a grant's level is passive or active; empty means passive"},
		{"not by a person", `{"target":"a.example","scope":["192.0.2.1"],"basis":"owned","by":"agent"}`, "a grant is a person's decision; it cannot be saved for an agent"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, file), []byte("["+tt.entry+"]"), 0o600); err != nil {
				t.Fatal(err)
			}
			s := Open(dir)
			g, ok, err := s.For("a.example")
			var bad *EntryError
			if ok || g.Target != "" || !errors.As(err, &bad) || bad.Grant.Target != "a.example" ||
				err.Error() != `the saved grant for "a.example" cannot be used: `+tt.want {
				t.Errorf("For = %+v, %v, %v; want none and %q", g, ok, err, tt.want)
			}
			if gs, err := s.List(); err != nil || len(gs) != 1 {
				t.Errorf("List = %v, %v; want the entry", gs, err)
			}
			if removed, err := remove(s, "a.example"); err != nil || !removed {
				t.Errorf("Remove = %v, %v; want it gone", removed, err)
			}
		})
	}
}

// Removing a grant that is not there writes nothing.
func TestGrantRemoveOfNothingWritesNothing(t *testing.T) {
	dir := t.TempDir()
	if ok, err := remove(Open(dir), "example.com"); ok || err != nil {
		t.Errorf("Remove = %v, %v; want false and no error", ok, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, file)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a grants file is there after it (err %v)", err)
	}
}

// Without the lock nothing is written. A folder stands where the lockfile
// goes, so it cannot be opened.
func TestGrantWithoutTheLockNothingIsWritten(t *testing.T) {
	dir := t.TempDir()
	s := Open(dir)
	if err := os.Mkdir(s.lockPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	err := s.Put(ownedGrant("example.com"))
	var step *fs.PathError
	if !errors.As(err, &step) || step.Path != s.lockPath() {
		t.Errorf("Put without the lock: err = %v, want one that names the lockfile", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, file)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a grants file is there after the refusal (err %v)", err)
	}
}

// Where the cops folder cannot be made, the error names that step. A folder
// that went away before a write is made again.
func TestGrantFolderIsMade(t *testing.T) {
	notAFolder := filepath.Join(t.TempDir(), "cops")
	if err := os.WriteFile(notAFolder, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := Open(notAFolder)
	for name, err := range map[string]error{"Put": s.Put(ownedGrant("example.com")), "write": s.write(nil)} {
		var step *fs.PathError
		if !errors.As(err, &step) || step.Op != "mkdir" {
			t.Errorf("%s: err = %v, want a failed mkdir", name, err)
		}
	}
	gone := Open(filepath.Join(t.TempDir(), "cops"))
	if err := gone.write([]Grant{ownedGrant("example.com")}); err != nil {
		t.Fatalf("write to a folder that went away: %v", err)
	}
	if _, ok, err := gone.For("example.com"); !ok || err != nil {
		t.Errorf("For after it = %v, %v; want the grant", ok, err)
	}
}

// A grants file the user cannot open, or a folder they cannot write to, is an
// error that leaves the saved grants as they were.
func TestGrantStoreWithoutAccess(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permissions do not stop this user")
	}
	dir := t.TempDir()
	s := Open(dir)
	if err := s.Put(ownedGrant("a.example")); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, file)
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(); err == nil || err.Error() != "the grants file in the cops folder cannot be read" {
		t.Errorf("List of a file that cannot be opened: err = %v", err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := s.Put(ownedGrant("b.example")); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("Put into a folder that cannot be written: err = %v, want a permission error", err)
	}
	if gs, err := s.List(); err != nil || len(gs) != 1 || gs[0].Target != "a.example" {
		t.Errorf("after it the store holds %v (err %v), want only a.example", gs, err)
	}
}

// The grants file is written owner-only, and a file other users can read is
// refused rather than trusted: another user must not be able to read or widen
// the egress scope.
func TestGrantFileIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissions are not enforced on Windows")
	}
	dir := t.TempDir()
	s := Open(dir)
	if err := s.Put(ownedGrant("example.com")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Errorf("the grants file is mode %v, want no access for group or others", info.Mode().Perm())
	}
	// Widen the file, as another user or a careless chmod would.
	if err := os.Chmod(filepath.Join(dir, file), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(); err == nil {
		t.Error("List read a world-readable grants file instead of refusing it")
	}
	if _, _, err := s.For("example.com"); err == nil {
		t.Error("For trusted a world-readable grants file")
	}
}

// A damaged grants file is an error, never a silent empty scope, and no write
// puts a new file in its place.
func TestGrantDamagedFileIsRefused(t *testing.T) {
	const text, want = "{not json", "the grants file in the cops folder is not the JSON cops wrote"
	dir := t.TempDir()
	p := filepath.Join(dir, file)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	s := Open(dir)
	if _, err := s.List(); err == nil || err.Error() != want {
		t.Errorf("List: err = %v, want %s", err, want)
	}
	if g, ok, err := s.For("example.com"); err == nil || err.Error() != want || ok {
		t.Errorf("For = %+v, %v, %v; want none and %s", g, ok, err, want)
	}
	if err := s.Put(ownedGrant("example.com")); err == nil || err.Error() != want {
		t.Errorf("Put: err = %v, want %s", err, want)
	}
	if ok, err := remove(s, "example.com"); err == nil || err.Error() != want || ok {
		t.Errorf("Remove = %v, %v; want false and %s", ok, err, want)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != text {
		t.Errorf("the damaged file is now %q (err %v), want it as it was", b, err)
	}
}

// A grants file that is not a regular file is refused, whatever it holds or
// points to.
func TestGrantFileThatIsNotRegularIsRefused(t *testing.T) {
	const want = "the grants file in the cops folder is damaged"
	folder := t.TempDir()
	if err := os.Mkdir(filepath.Join(folder, file), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(folder).List(); err == nil || err.Error() != want {
		t.Errorf("a folder: err = %v, want %s", err, want)
	}
	if runtime.GOOS == "windows" {
		return // making a link needs a right there that a test may not have
	}
	link, elsewhere := t.TempDir(), t.TempDir()
	if err := Open(elsewhere).Put(ownedGrant("example.com")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(elsewhere, file), filepath.Join(link, file)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := Open(link).For("example.com"); ok || err == nil || err.Error() != want {
		t.Errorf("a link: found %v, err = %v, want %s", ok, err, want)
	}
}

// The ranges a grant allows contain the addresses in scope and nothing else:
// the enforcement reads these.
func TestGrantPrefixesBoundTheScope(t *testing.T) {
	g := ownedGrant("net.example", "10.0.0.0/24", "192.0.2.7")
	ps, err := g.Prefixes()
	if err != nil || len(ps) != 2 {
		t.Fatalf("Prefixes = %v, %v", ps, err)
	}
	in := netip.MustParseAddr("10.0.0.9")
	out := netip.MustParseAddr("10.0.1.9")
	one := netip.MustParseAddr("192.0.2.7")
	if !ps[0].Contains(in) || ps[0].Contains(out) {
		t.Errorf("the /24 range contains %v=%v and %v=%v", in, ps[0].Contains(in), out, ps[0].Contains(out))
	}
	if !ps[1].Contains(one) || ps[1].Bits() != 32 {
		t.Errorf("the single address range = %v, want a /32 that contains %v", ps[1], one)
	}
}

// A revoke must never be lost to a write that overlaps it: if it could, the
// permission would come back and the gate's promise would break. Two writers
// run at once, many times; the removed grant is gone every time. Without the
// store lock, the concurrent Put reloads the old list and writes the removed
// grant back.
func TestGrantRemoveIsNeverLostUnderConcurrency(t *testing.T) {
	const iterations = 60
	for i := 0; i < iterations; i++ {
		s := Open(t.TempDir())
		if err := s.Put(ownedGrant("victim.example")); err != nil {
			t.Fatal(err)
		}
		if err := s.Put(ownedGrant("bystander.example")); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := remove(s, "victim.example"); err != nil {
				t.Errorf("iter %d: Remove: %v", i, err)
			}
		}()
		go func() {
			defer wg.Done()
			if err := s.Put(ownedGrant("other.example")); err != nil {
				t.Errorf("iter %d: Put: %v", i, err)
			}
		}()
		wg.Wait()
		if _, ok, err := s.For("victim.example"); err != nil {
			t.Fatalf("iter %d: For: %v", i, err)
		} else if ok {
			t.Fatalf("iter %d: the revoked grant came back; a remove was lost to a concurrent write", i)
		}
		// The concurrent writes both landed: nothing else was lost either.
		if _, ok, _ := s.For("bystander.example"); !ok {
			t.Fatalf("iter %d: an untouched grant was lost", i)
		}
		if _, ok, _ := s.For("other.example"); !ok {
			t.Fatalf("iter %d: the concurrently added grant was lost", i)
		}
	}
}

// A lockfile that a stopped run left behind does not lock the store: the
// system drops the lock with the process, so only the empty file remains.
func TestGrantLeftoverLockfileDoesNotBlock(t *testing.T) {
	s := Open(t.TempDir())
	if err := os.WriteFile(s.lockPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ownedGrant("net.example")); err != nil {
		t.Fatalf("Put with a leftover lockfile: %v", err)
	}
	if removed, err := remove(s, "net.example"); err != nil || !removed {
		t.Fatalf("Remove after it = %v, %v", removed, err)
	}
}

// The level is fail-closed: an empty or absent level is passive, so a grant
// saved before the field, or one a person did not mark active, never allows an
// active check. Only the exact value "active" does.
func TestLevelFailsClosedToPassive(t *testing.T) {
	g := ownedGrant("example.com") // no level set
	if g.AllowsActive() {
		t.Error("a grant with no level allows active; it must be passive")
	}
	g.Level = Passive
	if g.AllowsActive() {
		t.Error("a passive grant allows active")
	}
	g.Level = Active
	if !g.AllowsActive() {
		t.Error("an active grant does not allow active")
	}
}

// Validate and Put both reject a level that is not empty, passive or active,
// so a bad level can neither be loaded nor saved as something widening.
func TestInvalidLevelIsRejected(t *testing.T) {
	s := Open(t.TempDir())
	g := ownedGrant("example.com")
	g.Level = "root" // not a level
	if err := Validate(g); err == nil {
		t.Error("Validate accepted an unknown level")
	}
	if err := s.Put(g); err == nil {
		t.Error("Put saved a grant with an unknown level")
	}
	if gs, err := s.List(); err != nil || len(gs) != 0 {
		t.Errorf("after the refusal the store holds %v (err %v), want none", gs, err)
	}
	// Empty, passive and active all pass.
	for _, lv := range []Level{"", Passive, Active} {
		g.Level = lv
		if err := Validate(g); err != nil {
			t.Errorf("Validate rejected a valid level %q: %v", lv, err)
		}
		if err := s.Put(g); err != nil {
			t.Errorf("Put rejected a valid level %q: %v", lv, err)
		}
	}
}

// Validate names what a grant lacks.
func TestValidate(t *testing.T) {
	ok := Grant{Target: "example.com", Scope: []string{"192.0.2.5"}, Basis: Authorised, Until: "2999-01-01T00:00:00Z", By: Person}
	for _, tt := range []struct {
		name   string
		change func(*Grant)
		want   string
	}{
		{"authorised", func(*Grant) {}, ""},
		{"owned, no date", func(g *Grant) { g.Basis, g.Until = Owned, "" }, ""},
		{"no target", func(g *Grant) { g.Target = " " }, "a grant needs a target"},
		{"authorised, no date", func(g *Grant) { g.Until = "" }, "an authorised grant needs an end date"},
		{"authorised, a day only", func(g *Grant) { g.Until = "2999-01-01" }, "an authorised grant needs an end date"},
		{"unknown basis", func(g *Grant) { g.Basis = "borrowed" }, `a grant is owned or authorised, not "borrowed"`},
		{"a basis of 100 characters", func(g *Grant) { g.Basis = Basis(strings.Repeat("é", 100)) }, `a grant is owned or authorised, not "` + strings.Repeat("é", 100) + `"`},
		{"a longer basis is cut", func(g *Grant) { g.Basis = Basis(strings.Repeat("é", 101)) }, `a grant is owned or authorised, not "` + strings.Repeat("é", 100) + `"...`},
		{"a longer scope entry is cut", func(g *Grant) { g.Scope = []string{strings.Repeat("x", 101)} }, `the egress scope entry "` + strings.Repeat("x", 100) + `"... is not an address or a CIDR`},
		{"no scope", func(g *Grant) { g.Scope = nil }, "a grant must allow at least one address or range"},
		{"by an agent", func(g *Grant) { g.By = "agent" }, "a grant is a person's decision; it cannot be saved for an agent"},
		{"by a script", func(g *Grant) { g.By = "script" }, "a grant is a person's decision; it cannot be saved for an agent"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := ok
			tt.change(&g)
			got := ""
			if err := Validate(g); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("Validate = %q, want %q", got, tt.want)
			}
		})
	}
}

// A grant saved without a level (as every grant before this field was) reads
// back as passive, so adding the field never silently widens an old grant.
func TestLevellessGrantReadsAsPassive(t *testing.T) {
	dir := t.TempDir()
	s := Open(dir)
	g := ownedGrant("example.com") // no level
	if err := s.Put(g); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, ok, err := s.For("example.com")
	if err != nil || !ok {
		t.Fatalf("For: %v ok=%v", err, ok)
	}
	if got.AllowsActive() {
		t.Error("a levelless grant read back as active; it must be passive")
	}
}
