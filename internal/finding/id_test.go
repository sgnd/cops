package finding

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"testing"
)

var testKey = SecretKey{1, 2, 3}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func mustID(t *testing.T, kind Kind, rule, place, content string) string {
	t.Helper()
	id, err := ID(kind, rule, place, content)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustCodeID(t *testing.T, rule, file, snippet string) string {
	t.Helper()
	id, err := CodeID(rule, file, snippet)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestIDShapeAndStability(t *testing.T) {
	a := mustID(t, KindDependency, "GHSA-xxxx", "go.sum golang.org/x/net", "CVE-2099-0001")
	if !hex64.MatchString(a) {
		t.Fatalf("ID = %q, want 64 lowercase hex characters", a)
	}
	if b := mustID(t, KindDependency, "GHSA-xxxx", "go.sum golang.org/x/net", "CVE-2099-0001"); a != b {
		t.Errorf("same inputs gave %q and %q", a, b)
	}
}

// The recipe is a stored format: every saved ID and waiver depends on it.
// This rebuilds it from its documentation, so a change to it fails here and
// has to be a deliberate, versioned change.
func TestIDRecipe(t *testing.T) {
	h := sha256.New()
	h.Write([]byte("cops/finding/v1\x00"))
	for _, s := range []string{"code", "r", "a.go", "x"} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	if want, got := hex.EncodeToString(h.Sum(nil)), mustID(t, KindCode, "r", "a.go", "x"); got != want {
		t.Errorf("ID = %s, want %s", got, want)
	}
}

// A secret's content field is the keyed hash of a tag and the value, never the
// value itself.
func TestSecretIDRecipe(t *testing.T) {
	value := []byte("fake-test-value")
	mac := hmac.New(sha256.New, testKey[:])
	mac.Write(append([]byte("cops/secret/v2\x00"), value...))
	want := idOf(KindSecret, "r", "a.env", mac.Sum(nil))
	f, err := NewSecret(testKey, "r", "a.env", 1, value)
	if err != nil {
		t.Fatal(err)
	}
	if f.ID != want {
		t.Errorf("secret ID = %s, want %s", f.ID, want)
	}
}

// A value cannot be guessed from its ID without the key, and an unset key
// is an error, never a key everybody has.
func TestSecretIDNeedsTheKey(t *testing.T) {
	value := []byte("fake-test-value")
	a, err := NewSecret(testKey, "r", "a.env", 1, value)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSecret(SecretKey{9}, "r", "a.env", 1, value)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == b.ID {
		t.Error("two keys gave one ID")
	}
	if _, err := NewSecret(SecretKey{}, "r", "a.env", 1, value); err == nil {
		t.Error("NewSecret took an unset key")
	}
}

func TestIDSeparatesEveryInput(t *testing.T) {
	base := mustID(t, KindCode, "rule", "place", "content")
	others := map[string]string{
		"kind":    mustID(t, KindIaC, "rule", "place", "content"),
		"rule":    mustID(t, KindCode, "rule2", "place", "content"),
		"place":   mustID(t, KindCode, "rule", "place2", "content"),
		"content": mustID(t, KindCode, "rule", "place", "content2"),
		// Moving a boundary between fields must not give the same ID.
		"shifted": mustID(t, KindCode, "rulep", "lace", "content"),
		"joined":  mustID(t, KindCode, "rule", "", "placecontent"),
	}
	for name, id := range others {
		if id == base {
			t.Errorf("changing %s kept the ID", name)
		}
	}
}

func TestCodeIDIgnoresLineAndIndent(t *testing.T) {
	before := mustCodeID(t, "go.sql-concat", "internal/db/q.go", "q := \"SELECT * FROM t WHERE id=\" + id\n\trows, err := db.Query(q)")
	moved := mustCodeID(t, "go.sql-concat", "./internal/db/q.go", "\n\t\tq := \"SELECT * FROM t WHERE id=\" + id\n\n\t\t\trows, err := db.Query(q)  \n")
	if before != moved {
		t.Errorf("moving or re-indenting the code changed the ID: %s != %s", before, moved)
	}
	changed := mustCodeID(t, "go.sql-concat", "internal/db/q.go", "q := \"SELECT * FROM u WHERE id=\" + id\n\trows, err := db.Query(q)")
	if changed == before {
		t.Error("different code kept the ID")
	}
	otherFile := mustCodeID(t, "go.sql-concat", "internal/db/r.go", "q := \"SELECT * FROM t WHERE id=\" + id\n\trows, err := db.Query(q)")
	if otherFile == before {
		t.Error("the same code in another file kept the ID")
	}
}

// Paths are relative to the scan root with forward slashes, on every
// system, so the same file gives the same ID wherever the scan runs.
func TestCodeIDPaths(t *testing.T) {
	want := mustCodeID(t, "r", "internal/db/q.go", "x")
	for _, p := range []string{`internal\db\q.go`, "./internal/db/q.go", "internal//db/./q.go"} {
		if got := mustCodeID(t, "r", p, "x"); got != want {
			t.Errorf("CodeID with %q gave another ID", p)
		}
	}
	for _, p := range []string{"/home/u/repo/internal/db/q.go", "../q.go", `..\q.go`, `C:\repo\q.go`, "c:/repo/q.go", `\\host\share\q.go`, "", "."} {
		if _, err := CodeID("r", p, "x"); err == nil {
			t.Errorf("CodeID took %q, a path that is not inside the scan root", p)
		}
	}
}

// Only a drive letter followed by a colon and a slash is a Windows path;
// a colon elsewhere is a legal file name, and refusing it would hide a
// finding in that file.
func TestColonInAFileName(t *testing.T) {
	for _, p := range []string{"a:x.env", "conf/b:c.env", "ab:/x.env"} {
		if _, err := CodeID("r", p, "x"); err != nil {
			t.Errorf("CodeID refused %q: %v", p, err)
		}
		if _, err := NewSecret(testKey, "r", p, 1, []byte(fakeSecrets[0])); err != nil {
			t.Errorf("NewSecret refused %q: %v", p, err)
		}
	}
	for _, p := range []string{"C:/x.env", `c:\x.env`, "z:/x.env"} {
		if _, err := CodeID("r", p, "x"); err == nil {
			t.Errorf("CodeID took the drive path %q", p)
		}
	}
}
