// Package grant stores the saved, scoped permissions that let a red check
// reach a target without a person confirming it each time.
//
// A grant is a person's decision: it records the target, the egress scope it
// allows (the addresses and ranges a check may reach), whether the person
// owns the target or holds a written authorisation that ends on a date, and
// when and by whom it was saved. An agent can never write one; the field By
// is always [Person].
//
// The grants live in one file in cops's own folder that only its owner can
// read or write, so another user on the machine cannot widen the scope. The
// egress scope is read before every outbound request (see the exposure
// engine), and everything here fails closed: no scope, a damaged file, a
// grant past its date or an entry that is not an address all mean "reach
// nothing", never "reach anything".
package grant

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// file is the name of the grants file inside cops's folder.
const file = "grants.json"

// Person is the only value By may hold: a grant is a person's decision.
const Person = "person"

// Basis is how a person holds the right to test a target.
type Basis string

const (
	Owned      Basis = "owned"      // the person owns the target
	Authorised Basis = "authorised" // the person holds a written authorisation
)

// Level is how intrusive a check may be under this grant. A passive grant
// allows only the reads (crawl, headers, TLS, discover); an active grant also
// allows the proof-only active checks. The field is fail-closed: an
// empty or absent level is passive, so a grant saved before the field, or one
// a person did not mark active, never permits an active check.
type Level string

const (
	Passive Level = "passive" // crawl, read, discover; no attack payload
	Active  Level = "active"  // proof-only active checks
)

// Grant is one saved permission for one target.
type Grant struct {
	Target  string   `json:"target"`          // the host or address, canonical
	Scope   []string `json:"scope"`           // the egress allow list: addresses and CIDRs
	Level   Level    `json:"level,omitempty"` // empty/absent = passive (fail-closed); active opts in to proof checks
	Basis   Basis    `json:"basis"`           // owned or authorised
	Until   string   `json:"until,omitempty"` // RFC3339 time the authorisation ends; empty when owned
	Ref     string   `json:"ref,omitempty"`   // the authorisation reference, such as a ticket
	Granted string   `json:"granted"`         // RFC3339 time the grant was saved
	By      string   `json:"by"`              // always Person: an agent never writes a grant
}

// Allows reports whether this grant permits an active proof check. The one
// the strong guarantee of active proof: only a grant whose level is exactly [Active]
// allows it; an empty, passive, or unknown level does not.
func (g Grant) AllowsActive() bool { return g.Level == Active }

var (
	errNoScope   = errors.New("a grant must allow at least one address or range")
	errNotPerson = errors.New("a grant is a person's decision; it cannot be saved for an agent")
	errLevel     = errors.New("a grant's level is passive or active; empty means passive")
)

// validLevel is true for the only values a stored level may hold: empty
// (read as passive), passive, or active. Any other value is refused, so a
// level that is neither can be neither saved nor loaded as something widening.
func validLevel(l Level) bool {
	switch l {
	case "", Passive, Active:
		return true
	}
	return false
}

// Expired reports whether the grant no longer permits a check at now. An
// owned grant never expires. An authorised grant expires at its end date,
// and a missing, damaged or unreadable date counts as expired, so a broken
// grant never widens access.
func (g Grant) Expired(now time.Time) bool {
	if g.Basis == Owned {
		return false
	}
	end, err := time.Parse(time.RFC3339, g.Until)
	if err != nil {
		return true
	}
	return !now.Before(end)
}

// Prefixes parses the egress scope into address ranges for the enforcement in
// the binary. A bare address becomes a single-address range. An empty scope,
// or an entry that is neither an address nor a CIDR, is an error: the check
// then reaches nothing.
func (g Grant) Prefixes() ([]netip.Prefix, error) {
	if len(g.Scope) == 0 {
		return nil, errNoScope
	}
	ps := make([]netip.Prefix, 0, len(g.Scope))
	for _, s := range g.Scope {
		p, err := ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("the egress scope entry %s is not an address or a CIDR", quoted(s))
		}
		ps = append(ps, p)
	}
	return ps, nil
}

// maxShown is how many characters of a word of the grants file an error gives.
const maxShown = 100

// quoted is s for an error: in quotes, and cut when it is long.
func quoted(s string) string {
	if r := []rune(s); len(r) > maxShown {
		return strconv.Quote(string(r[:maxShown])) + "..."
	}
	return strconv.Quote(s)
}

// ParsePrefix reads one egress scope entry: an address (becoming a
// single-address range) or a CIDR. The range it returns is normalised, so a
// containment check is exact.
func ParsePrefix(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return p.Masked(), nil
}

// Store is the grants file in one folder. The zero value is not usable; call
// [Open].
type Store struct {
	dir string
}

// Open returns the store in dir, which is cops's folder (see package home).
// The folder and the file are made on the first write.
func Open(dir string) *Store { return &Store{dir: dir} }

func (s *Store) path() string { return filepath.Join(s.dir, file) }

// lockPath is the sidecar lockfile that serialises writers of the store.
func (s *Store) lockPath() string { return filepath.Join(s.dir, file+".lock") }

// locked runs fn while holding an exclusive lock on the store, so two writers
// cannot lose each other's change (above all, a revoke that overlaps another
// write). The lock is released when fn returns. It fails closed: if the lock
// cannot be taken, fn does not run and the write is refused.
func (s *Store) locked(fn func() error) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	unlock, err := lockFile(s.lockPath())
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// List returns every saved grant, by target. A folder with no grants file is
// no grants, not an error.
func (s *Store) List() ([]Grant, error) {
	gs, err := s.load()
	if err != nil {
		return nil, err
	}
	sortByTarget(gs)
	return gs, nil
}

// sortByTarget keeps the order of entries with the same target: For gives the
// first of them.
func sortByTarget(gs []Grant) {
	slices.SortStableFunc(gs, func(a, b Grant) int { return strings.Compare(a.Target, b.Target) })
}

// EntryError says that the grants file has an entry for a target that
// [Validate] refuses, such as one edited by hand.
type EntryError struct {
	Grant Grant // the entry as it is in the file
	Err   error // what is wrong with it
}

func (e *EntryError) Error() string {
	return fmt.Sprintf("the saved grant for %q cannot be used: %v", e.Grant.Target, e.Err)
}

func (e *EntryError) Unwrap() error { return e.Err }

// For returns the grant for target, if there is one. An entry that Validate
// refuses is an [*EntryError], never a grant. List and Remove still read such
// an entry, so a person can see it and take it away.
func (s *Store) For(target string) (Grant, bool, error) {
	gs, err := s.load()
	if err != nil {
		return Grant{}, false, err
	}
	for _, g := range gs {
		if g.Target == target {
			if err := Validate(g); err != nil {
				return Grant{}, false, &EntryError{Grant: g, Err: err}
			}
			return g, true, nil
		}
	}
	return Grant{}, false, nil
}

// Put saves g in the place of every grant with the same target, so no older
// scope stays. It refuses a grant that [Validate] refuses. The file is written
// in one step with owner-only permissions, so a reader never sees half a file
// and no other user can read or change the egress scope.
func (s *Store) Put(g Grant) error {
	if err := Validate(g); err != nil {
		return err
	}
	return s.locked(func() error {
		gs, err := s.load()
		if err != nil {
			return err
		}
		gs = slices.DeleteFunc(gs, func(old Grant) bool { return old.Target == g.Target })
		return s.write(append(gs, g))
	})
}

// Remove deletes the grant for target. ok is false when there was none.
func (s *Store) Remove(target string) (ok bool, err error) {
	return s.RemoveFunc(func(t string) bool { return t == target })
}

// RemoveFunc deletes every grant whose target, as it is in the file, match
// takes. ok is false when there was none. The whole read-modify-write runs under the store lock, so a revoke is never
// lost to a write that overlaps it.
func (s *Store) RemoveFunc(match func(target string) bool) (ok bool, err error) {
	err = s.locked(func() error {
		gs, e := s.load()
		if e != nil {
			return e
		}
		kept := make([]Grant, 0, len(gs))
		for _, g := range gs {
			if match(g.Target) {
				ok = true
				continue
			}
			kept = append(kept, g)
		}
		if !ok {
			return nil
		}
		return s.write(kept)
	})
	if err != nil {
		return false, err
	}
	return ok, nil
}

// load reads the grants file. A file other users can read, one that is not a
// regular file, or one that is not the grants cops wrote is an error, so a
// tampered or damaged file never passes as an empty or a different scope.
func (s *Store) load() ([]Grant, error) {
	p := s.path()
	info, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("the grants file in the cops folder is damaged")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("the grants file in the cops folder can be read by other users; run chmod 600 on it")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, errors.New("the grants file in the cops folder cannot be read")
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil
	}
	var gs []Grant
	if err := json.Unmarshal(b, &gs); err != nil {
		return nil, errors.New("the grants file in the cops folder is not the JSON cops wrote")
	}
	return gs, nil
}

// write saves gs atomically with owner-only permissions: a temporary file
// beside the target, then a rename, so two runs at once end with one whole
// file.
func (s *Store) write(gs []Grant) error {
	sortByTarget(gs)
	b, err := json.MarshalIndent(gs, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, file+".*") // mode 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path())
}

// Validate checks that a grant is well formed, before it is saved and before
// a check uses it: a target, a basis with the field its basis needs, a usable
// scope, and a person behind it. It returns a message fit for a person.
func Validate(g Grant) error {
	if strings.TrimSpace(g.Target) == "" {
		return errors.New("a grant needs a target")
	}
	switch g.Basis {
	case Owned:
	case Authorised:
		if _, err := time.Parse(time.RFC3339, g.Until); err != nil {
			return errors.New("an authorised grant needs an end date")
		}
	default:
		return fmt.Errorf("a grant is owned or authorised, not %s", quoted(string(g.Basis)))
	}
	if _, err := g.Prefixes(); err != nil {
		return err
	}
	if !validLevel(g.Level) {
		return errLevel
	}
	if g.By != Person {
		return errNotPerson
	}
	return nil
}
