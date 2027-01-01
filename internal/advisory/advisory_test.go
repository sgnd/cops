package advisory

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/engine/dependency"
)

// number reads a file that holds its number of entries, with more kinds and
// the unreadable and the broken ones after it: "10 5 1 0".
func number(_ context.Context, p string) (dependency.Tally, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return dependency.Tally{}, err
	}
	var n [4]int
	for i, w := range strings.Fields(string(b)) {
		if n[i], err = strconv.Atoi(w); err != nil {
			return dependency.Tally{}, err
		}
	}
	return dependency.Tally{Kinds: map[string]int{"a": n[0], "b": n[1]}, Unreadable: n[2], Broken: n[3]}, nil
}

// server answers each path with what handle does, over TLS.
func server(t *testing.T, handle http.HandlerFunc) (*httptest.Server, *http.Client) {
	t.Helper()
	s := httptest.NewTLSServer(handle)
	t.Cleanup(s.Close)
	c := newClient()
	c.Transport.(*http.Transport).TLSClientConfig.RootCAs = s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return s, c
}

func quiet(string) {}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUpdatePutsAFileInPlace(t *testing.T) {
	var asked *http.Request
	s, c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/now" {
			http.Redirect(w, r, "/dated", http.StatusFound)
			return
		}
		asked = r
		io.WriteString(w, "12")
	})
	dir := filepath.Join(t.TempDir(), "data")
	var said []string
	rs, err := update(context.Background(), c, []source{{"fake", s.URL + "/now", "osv/f", 100, "", number}}, dir, func(l string) { said = append(said, l) })
	if err != nil || len(rs) != 1 || rs[0].Entries != 12 || rs[0].Error != "" || read(t, filepath.Join(dir, "osv", "f")) != "12" {
		t.Fatalf("%+v, %v", rs, err)
	}
	if at, ok := fetchedAt(filepath.Join(dir, "osv", "f")); !ok || time.Since(at) > time.Minute {
		t.Errorf("fetched at %v, %v", at, ok)
	}
	if len(said) != 1 || !strings.Contains(said[0], "fake") {
		t.Errorf("said %q", said)
	}
	// Nothing of this machine goes out.
	if asked.URL.RawQuery != "" || asked.Header.Get("User-Agent") != "cops" || asked.Header.Get("Accept-Encoding") != "" || asked.Header.Get("Referer") != "" && !strings.HasPrefix(asked.Header.Get("Referer"), s.URL) || asked.Header.Get("Cookie") != "" {
		t.Errorf("asked %v %v", asked.URL, asked.Header)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, tempName)); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// Whatever goes wrong, the file that was there stays, the next source still
// goes on, and no word of the server is repeated.
func TestAFailedFetchKeepsWhatWasThere(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "100") }))
	defer other.Close()
	s, c := server(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good":
			io.WriteString(w, "100")
		case "/error":
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, "100")
		case "/damaged":
			io.WriteString(w, "hostile")
		case "/cut":
			w.Header().Set("Content-Length", "50")
			io.WriteString(w, "100")
		case "/large":
			io.WriteString(w, strings.Repeat("1", 200))
		case "/larger":
			w.(http.Flusher).Flush() // no length is told
			io.WriteString(w, "100"+strings.Repeat(" ", 200))
		case "/shrunk":
			io.WriteString(w, "49")
		case "/kind-gone":
			io.WriteString(w, "100 4")
		case "/unreadable":
			io.WriteString(w, "100 10 2")
		case "/broken":
			io.WriteString(w, "100 10 1 111")
		case "/away":
			http.Redirect(w, r, other.URL, http.StatusFound)
		case "/plain":
			http.Redirect(w, r, "http://"+r.Host+"/good", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	})
	for _, path := range []string{"/error", "/damaged", "/cut", "/large", "/larger", "/shrunk", "/kind-gone", "/unreadable", "/broken", "/away", "/plain", "/loop"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "f"), []byte("100 10 1 5"), 0o600); err != nil {
			t.Fatal(err)
		}
		rs, err := update(context.Background(), c, []source{{"bad", s.URL + path, "f", 100, "", number}, {"good", s.URL + "/good", "g", 100, "", number}}, dir, quiet)
		if err == nil || len(rs) != 2 || rs[0].Error == "" || rs[0].Entries != 0 || strings.Contains(rs[0].Error, "hostile") || rs[1].Entries != 100 {
			t.Errorf("%s: %+v, %v", path, rs, err)
		}
		if read(t, filepath.Join(dir, "f")) != "100 10 1 5" {
			t.Errorf("%s: the file that was there is gone", path)
		}
		if left, _ := filepath.Glob(filepath.Join(dir, tempName)); len(left) != 0 {
			t.Errorf("%s: left behind: %v", path, left)
		}
	}
	// Half of what was there is still taken, and a damaged one is replaced.
	for before, answer := range map[string]string{"200": "100", "damaged": "100"} {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "f"), []byte(before), 0o600)
		if _, err := update(context.Background(), c, []source{{"good", s.URL + "/good", "f", 100, "", number}}, dir, quiet); err != nil || read(t, filepath.Join(dir, "f")) != answer {
			t.Errorf("%s before: %v", before, err)
		}
	}
}

func TestRedirectsStayWithTheSource(t *testing.T) {
	first := httptest.NewRequest(http.MethodGet, "https://example.com/a", nil)
	for to, want := range map[string]bool{"https://example.com/b": true, "http://example.com/b": false, "https://example.com.evil.test/b": false, "https://example.com:8443/b": false} {
		if err := sameHost(httptest.NewRequest(http.MethodGet, to, nil), []*http.Request{first}); (err == nil) != want {
			t.Errorf("%s = %v", to, err)
		}
	}
}

func TestUpdateStopsWhenTheTimeIsUp(t *testing.T) {
	s, c := server(t, func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	rs, err := update(ctx, c, []source{{"slow", s.URL, "f", 100, "", number}}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(rs[0].Error, "--timeout") || time.Since(start) > 5*time.Second {
		t.Errorf("%+v, %v", rs, err)
	}
}

func TestWhatAStoppedRunLeftIsRemoved(t *testing.T) {
	dir := t.TempDir()
	for name, age := range map[string]time.Duration{"download-old": 25 * time.Hour, "download-new": time.Hour, "mine": 99 * time.Hour} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, time.Time{}, time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := update(context.Background(), newClient(), nil, dir, quiet); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"download-old": false, "download-new": true, "mine": true} {
		if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != want {
			t.Errorf("%s is there: %v, want %v", name, err == nil, want)
		}
	}
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	if _, err := Find(dir); !errors.Is(err, ErrNone) {
		t.Errorf("an empty folder = %v", err)
	}
	old := time.Now().Add(-50 * time.Hour).Truncate(time.Second)
	stamp := func(p string, at time.Time) {
		t.Helper()
		if err := os.WriteFile(p+timeSuffix, []byte(at.Format(time.RFC3339)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i, s := range sources {
		p := filepath.Join(dir, filepath.FromSlash(s.file))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			stamp(p, old)
		} else {
			stamp(p, time.Now())
		}
		if _, err := Find(dir); i < len(sources)-1 && !errors.Is(err, ErrPart) {
			t.Errorf("%d of the files = %v", i+1, err)
		}
	}
	f, err := Find(dir)
	if err != nil || !f.Fetched.Equal(old) || f.Pack != filepath.Join(dir, "osv") {
		t.Errorf("Find = %+v, %v", f, err)
	}
	for _, p := range []string{f.KEV, f.EPSS} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
	// Without its time the data is of unknown age, whatever the file says.
	os.Remove(f.KEV + timeSuffix)
	if f, err := Find(dir); err != nil || !f.Fetched.IsZero() {
		t.Errorf("without a time: %+v, %v", f, err)
	}
	// A link in the place of a file is not the file.
	if err := errors.Join(os.Rename(f.EPSS, f.EPSS+".x"), os.Symlink(f.EPSS+".x", f.EPSS)); err != nil {
		t.Fatal(err)
	}
	if got, err := Find(dir); !errors.Is(err, ErrPart) || got.Pack != f.Pack || strings.Join(got.Ecosystems, " ") != "Go npm Maven PyPI Packagist crates.io" {
		t.Errorf("with a link: %+v, %v", got, err)
	}
	// Only the files that are there count for their ecosystem, and with none
	// of them the list is empty, not nil: nil means it is not known.
	ecosystems := []string{"Go", "npm", "Maven", "PyPI", "Packagist", "crates.io"}
	for i, eco := range ecosystems {
		gone := eco + ".zip"
		if err := os.Remove(filepath.Join(f.Pack, gone)); err != nil {
			t.Fatal(err)
		}
		want := strings.Join(ecosystems[i+1:], " ")
		if got, err := Find(dir); !errors.Is(err, ErrPart) || got.Ecosystems == nil || strings.Join(got.Ecosystems, " ") != want {
			t.Errorf("without %s: %+v, %v", gone, got, err)
		}
	}
}

func TestUpdateRefusesALinkedFolder(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "osv")); err != nil {
		t.Fatal(err)
	}
	if rs, err := update(context.Background(), newClient(), nil, dir, quiet); err == nil || rs != nil {
		t.Errorf("%v, %v", rs, err)
	}
}

// Every source is asked for over TLS, at an address that says nothing.
func TestSources(t *testing.T) {
	for _, s := range sources {
		if !strings.HasPrefix(s.url, "https://") || strings.Contains(s.url, "?") || s.max <= 0 || s.count == nil {
			t.Errorf("source %s", s.name)
		}
	}
}

// Each ecosystem the engine reads has one file of its own, from OSV's folder
// of that name, and cops update fetches it. crates.io is the ecosystem of
// Cargo.lock.
func TestCratesIOHasItsFile(t *testing.T) {
	for _, s := range sources {
		if s.eco == "crates.io" {
			if s.url != "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip" || s.file != "osv/crates.io.zip" || s.max > 256<<20 {
				t.Errorf("source %+v", s)
			}
			return
		}
	}
	t.Error("no source for crates.io")
}

// A file of advisories may grow, but not without bound: each limit leaves
// room for four times the size measured on 2026-12-19 and is no more than
// 256 MB, so a server that sends without end is stopped early.
func TestAdvisoryFileLimits(t *testing.T) {
	measured := map[string]int64{"osv/Maven.zip": 10787085, "osv/PyPI.zip": 38826953, "osv/Packagist.zip": 11594873}
	for _, s := range sources {
		if size, ok := measured[s.file]; ok && (s.max < 4*size || s.max > 256<<20) {
			t.Errorf("%s: limit %d, measured %d", s.file, s.max, size)
		}
	}
}

// A file that is mostly about another ecosystem is not put in place, and the
// error says why.
func TestAFileMostlyAboutAnotherEcosystemIsNotUsed(t *testing.T) {
	s, c := server(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "12") })
	mixed := func(context.Context, string) (dependency.Tally, error) {
		return dependency.Tally{}, dependency.ErrPackMixed
	}
	dir := t.TempDir()
	rs, err := update(context.Background(), c, []source{{"fake", s.URL, "f", 100, "npm", mixed}}, dir, quiet)
	if err == nil || len(rs) != 1 || rs[0].Error != "the file that arrived is damaged: fewer than half of its entries name npm" {
		t.Errorf("%+v, %v", rs, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "f")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file was put in place: %v", err)
	}
}
