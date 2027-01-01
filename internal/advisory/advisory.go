// Package advisory fetches the public data the dependency engine looks
// packages up in, and keeps it in the cops folder. It asks for whole files
// at fixed addresses, so nobody learns which packages a project has. It is
// the only place of cops that fetches data, and runs only for cops update.
//
// A fetched file takes the place of the one before only when it arrived
// whole, can be read as a scan reads it, names its own ecosystem in at least
// half of its entries, has no more unreadable entries, and
// of no kind less than half of what was there: a data set that shrinks so is
// more likely broken than right, and would make packages look clean.
package advisory

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sgnd/cops/internal/engine/dependency"
	"github.com/sgnd/cops/internal/openfile"
)

// Files are the places of the data on this machine.
type Files struct {
	Pack, KEV, EPSS string
	Ecosystems      []string  // those whose own file of advisories is there; never nil
	Fetched         time.Time // when the oldest of them was fetched; zero when that is not known
}

var (
	// ErrNone is for a cops folder without the data.
	ErrNone = errors.New("there is no advisory data on this machine yet")
	// ErrPart is for data of which a part is missing. The places are given
	// all the same, and a scan that needs that part fails: it is told which
	// ecosystems have their file.
	ErrPart = errors.New("a part of the advisory data is missing")
)

// source is one file that is fetched.
type source struct {
	name  string // for a person
	url   string
	file  string // below the folder, with forward slashes
	max   int64
	eco   string                                                        // the ecosystem of its advisories, if it has any
	count func(ctx context.Context, p string) (dependency.Tally, error) // reads all of it
}

func osv(ecosystem string) func(context.Context, string) (dependency.Tally, error) {
	return func(ctx context.Context, p string) (dependency.Tally, error) {
		return dependency.CheckPack(ctx, p, ecosystem)
	}
}

var sources = []source{
	{"Go advisories (OSV)", "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip", "osv/Go.zip", 1 << 30, "Go", osv("Go")},
	{"npm advisories (OSV)", "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip", "osv/npm.zip", 4 << 30, "npm", osv("npm")},
	{"Maven advisories (OSV)", "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip", "osv/Maven.zip", 256 << 20, "Maven", osv("Maven")},
	{"PyPI advisories (OSV)", "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip", "osv/PyPI.zip", 256 << 20, "PyPI", osv("PyPI")},
	{"Packagist advisories (OSV)", "https://osv-vulnerabilities.storage.googleapis.com/Packagist/all.zip", "osv/Packagist.zip", 256 << 20, "Packagist", osv("Packagist")},
	{"crates.io advisories (OSV)", "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip", "osv/crates.io.zip", 256 << 20, "crates.io", osv("crates.io")},
	{"known exploited vulnerabilities (CISA)", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "kev.json", 64 << 20, "",
		func(_ context.Context, p string) (dependency.Tally, error) { return dependency.CheckKEV(p) }},
	{"exploit scores (EPSS, FIRST)", "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", "epss.csv.gz", 64 << 20, "", dependency.CheckEPSS},
}

// Dir is the folder of the data below the cops folder.
func Dir(home string) string { return filepath.Join(home, "data") }

// Find returns the places of the data in dir. It does not read it.
func Find(dir string) (Files, error) {
	f := Files{Pack: filepath.Join(dir, "osv"), KEV: filepath.Join(dir, "kev.json"), EPSS: filepath.Join(dir, "epss.csv.gz"), Ecosystems: []string{}}
	missing, none, known := 0, 0, true
	for _, s := range sources {
		p := filepath.Join(dir, filepath.FromSlash(s.file))
		if info, err := os.Lstat(p); err != nil || !info.Mode().IsRegular() {
			missing++
			if errors.Is(err, fs.ErrNotExist) {
				none++
			}
			continue
		}
		if s.eco != "" {
			f.Ecosystems = append(f.Ecosystems, s.eco)
		}
		at, ok := fetchedAt(p)
		known = known && ok
		if f.Fetched.IsZero() || at.Before(f.Fetched) {
			f.Fetched = at
		}
	}
	if !known {
		f.Fetched = time.Time{}
	}
	switch {
	case none == len(sources):
		return Files{}, ErrNone
	case missing > 0:
		return f, ErrPart
	}
	return f, nil
}

// The time a file was fetched is kept beside it and not taken from the file
// system: a copy of the folder, which is how it gets to a machine without
// network, would make old data look new.
const timeSuffix = ".fetched"

func fetchedAt(p string) (time.Time, bool) {
	f, _, err := openfile.Regular(p + timeSuffix)
	if err != nil {
		return time.Time{}, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 100)) // a time is far shorter
	if err != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return t, err == nil
}

// Result is how one file went. Error is not in the JSON: a file that was
// not updated makes update answer with an error, whose message says why.
type Result struct {
	Name    string `json:"name"`
	Source  string `json:"source"`
	Entries int    `json:"entries"` // 0 when it was not replaced
	Error   string `json:"-"`
}

// Update fetches every file into dir and says what it is doing with say. A
// file that fails leaves the one before in place, and the others go on. It
// returns an error when one failed.
func Update(ctx context.Context, dir string, say func(string)) ([]Result, error) {
	return update(ctx, newClient(), sources, dir, say)
}

func newClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	t.ResponseHeaderTimeout = 30 * time.Second
	t.DisableCompression = true // the length that arrives is then the one that was told
	return &http.Client{Transport: t, CheckRedirect: sameHost}
}

// sameHost lets a source name a newer file, but not send cops elsewhere.
func sameHost(r *http.Request, via []*http.Request) error {
	if len(via) > 3 || r.URL.Scheme != "https" || r.URL.Host != via[0].URL.Host {
		return errors.New("a redirect to another place")
	}
	return nil
}

func update(ctx context.Context, c *http.Client, from []source, dir string, say func(string)) ([]Result, error) {
	if err := os.MkdirAll(filepath.Join(dir, "osv"), 0o700); err != nil {
		return nil, errors.New("the data folder cannot be made in the cops folder")
	}
	if info, err := os.Lstat(filepath.Join(dir, "osv")); err != nil || !info.IsDir() {
		return nil, errors.New("the osv folder in the data folder is a link; a check does not follow it")
	}
	removeLeft(dir)
	rs := make([]Result, 0, len(from))
	failed := 0
	for _, s := range from {
		n, err := s.fetch(ctx, c, dir, say)
		r := Result{Name: s.name, Source: s.url, Entries: n}
		if err != nil {
			failed++
			r.Entries, r.Error = 0, err.Error()
		}
		rs = append(rs, r)
	}
	if failed > 0 {
		return rs, fmt.Errorf("%d of %d files were not updated", failed, len(from))
	}
	return rs, nil
}

const tempName = "download-*"

// removeLeft removes what a run that was stopped a day ago or more left.
func removeLeft(dir string) {
	left, _ := filepath.Glob(filepath.Join(dir, tempName))
	for _, p := range left {
		if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) > 24*time.Hour {
			os.Remove(p)
		}
	}
}

// fetch replaces the file of s below dir. The texts of its errors are fixed:
// what a server answers is not repeated.
func (s source) fetch(ctx context.Context, c *http.Client, dir string, say func(string)) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return 0, errors.New("the address is not valid")
	}
	req.Header.Set("User-Agent", "cops")
	resp, err := c.Do(req)
	if err != nil {
		return 0, fail(ctx, "the server cannot be reached, or sends elsewhere")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("the server answered %d", resp.StatusCode)
	}
	if resp.ContentLength > s.max {
		return 0, errors.New("the file is larger than cops accepts")
	}
	if resp.ContentLength > 0 {
		say(fmt.Sprintf("fetching %s, %.1f MB", s.name, float64(resp.ContentLength)/1e6))
	} else {
		say("fetching " + s.name)
	}
	f, err := os.CreateTemp(dir, tempName) // mode 0600
	if err != nil {
		return 0, errors.New("a file cannot be made in the data folder")
	}
	defer os.Remove(f.Name()) // gone already when it went well
	n, err := io.Copy(f, io.LimitReader(resp.Body, s.max+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		return 0, fail(ctx, "the file did not arrive whole, or the disk is full")
	case n > s.max:
		return 0, errors.New("the file is larger than cops accepts")
	}
	entries, err := s.count(ctx, f.Name())
	switch {
	case errors.Is(err, dependency.ErrPackMixed):
		return 0, fail(ctx, "the file that arrived is damaged: fewer than half of its entries name "+s.eco)
	case err != nil:
		return 0, fail(ctx, "the file that arrived cannot be read")
	}
	to := filepath.Join(dir, filepath.FromSlash(s.file))
	if before, err := s.count(ctx, to); err == nil {
		const force = "; to take it all the same, delete the data folder first"
		for kind, n := range before.Kinds {
			if entries.Kinds[kind] < n/2 {
				return 0, fmt.Errorf("the new file has %d %s entries and the one here %d%s", entries.Kinds[kind], kind, n, force)
			}
		}
		if entries.Unreadable > before.Unreadable {
			return 0, fmt.Errorf("the new file has %d entries that cannot be read and the one here %d%s", entries.Unreadable, before.Unreadable, force)
		}
		// A few more are normal. Many more mean the format has changed, and
		// every package with an advisory would then fail the check.
		if entries.Broken > 2*before.Broken+100 {
			return 0, fmt.Errorf("the new file has %d entries that can be read only in part and the one here %d%s", entries.Broken, before.Broken, force)
		}
	}
	if ctx.Err() != nil {
		return 0, fail(ctx, "")
	}
	if err := os.Rename(f.Name(), to); err != nil {
		return 0, errors.New("the new file cannot be put in its place")
	}
	// A run stopped between the two leaves the older time, which is safe.
	if err := os.WriteFile(to+timeSuffix, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		return 0, errors.New("the new file is in place, but not the time it was fetched")
	}
	return entries.Total(), nil
}

// fail is an error with text, or with the reason the run ended.
func fail(ctx context.Context, text string) error {
	if ctx.Err() != nil {
		return errors.New("the time is up; give more with --timeout")
	}
	return errors.New(text)
}
