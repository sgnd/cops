package dependency

import (
	"archive/zip"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sgnd/cops/internal/openfile"
)

// pack is what the advisory data says about the packages of one scan.
type pack struct {
	index  map[string][]*advisory // by key, of the wanted packages only
	perEco map[string]int         // advisories of each ecosystem, all of them
	kev    map[string]bool        // the CVEs of index that are known to be exploited
	epss   map[string]float64     // the score of each CVE of index that has one

	unclear map[string]bool // advisories that may cover a package read, and the engine cannot tell (affected.unclear)
	endless map[string]bool // the same, left out because their range has no end (affected.endless)
}

func key(ecosystem, name string) string { return ecosystem + "\x00" + name }

// load reads the advisory data and keeps what is about pkgs. goMods are the Go
// modules the go.mod files name, those that are not in pkgs too; it adds to
// them the ones the Go database names.
func (e *Engine) load(ctx context.Context, pkgs []Package, goMods map[string]bool, sum *Summary) (*pack, error) {
	want := map[string]bool{}
	for _, p := range pkgs {
		want[key(p.Ecosystem, p.Name)] = true
	}
	l := loader{ctx: ctx, max: e.maxAdv, want: want, goMods: goMods, ecos: e.ecos, sum: sum,
		pack: &pack{index: map[string][]*advisory{}, perEco: map[string]int{}, unclear: map[string]bool{}, endless: map[string]bool{}}}
	if err := l.folder(e.pack); err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}
	if sum.Advisories == 0 {
		return nil, errPackNone
	}
	l.place()
	cves := map[string]bool{}
	for _, as := range l.pack.index {
		for _, a := range as {
			for _, c := range a.cves {
				cves[c] = true
			}
		}
	}
	var err error
	if e.kev != "" {
		if l.pack.kev, _, err = readKEV(e.kev, cves); err != nil {
			return nil, err
		}
	}
	if e.epss != "" {
		if l.pack.epss, _, err = readEPSS(ctx, e.epss, cves); err != nil {
			return nil, err
		}
	}
	return l.pack, nil
}

type loader struct {
	ctx  context.Context
	max  int64
	want map[string]bool
	sum  *Summary
	pack *pack
	each func(*advisory) // called with every usable advisory, if set

	ecos       []string // those whose advisories are in a zip file of that name
	eco        string   // the ecosystem of the zip file being read (zipOf)
	all, named int      // the advisories of that file that are in force, and those of them that name eco

	goMods map[string]bool // the paths known to be Go modules
	below  []goEntry       // entries that name a path below a wanted Go module
}

// goEntry is the entry of an advisory at an index of its affected.
type goEntry struct {
	a  *advisory
	at int
}

// folder reads every .json file under dir, and every .json file in a .zip
// file under it, in the order of their names, so that a scan gives the same
// on every run. A link, to a file or a folder, is counted as not regular
// and not followed.
func (l *loader) folder(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil && info.Mode()&fs.ModeSymlink != 0 {
		return errPackLink
	}
	if err != nil || !info.IsDir() {
		return errPackRoot
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if cerr := l.ctx.Err(); cerr != nil {
			return cerr
		}
		switch {
		case err != nil:
			return errPackRead
		case d.IsDir():
			return nil
		case !d.Type().IsRegular():
			l.sum.NotRegular++
			return nil
		case strings.HasSuffix(d.Name(), ".zip"):
			if eco := strings.TrimSuffix(d.Name(), ".zip"); slices.Contains(l.ecos, eco) {
				return l.zipOf(p, eco)
			}
			return l.zip(p)
		case !strings.HasSuffix(d.Name(), ".json"):
			return nil
		}
		a, err := readAdvisory(p, d, l.max)
		if errors.Is(err, errPackRead) {
			return err
		}
		l.add(a) // nil when it is not usable
		return nil
	})
}

// zipOf is zip for the file of the advisories of eco. Every advisory there
// names eco, unless it is withdrawn and names nothing. A file where fewer than
// half do is not what it should be, and is refused with ErrPackMixed.
func (l *loader) zipOf(p, eco string) error {
	l.eco, l.all, l.named = eco, 0, 0
	if err := l.zip(p); err != nil {
		return err
	}
	if 2*l.named < l.all {
		return ErrPackMixed
	}
	return nil
}

// zip reads the .json files of the zip file at p, several at once: a file
// with every npm advisory has a quarter of a million.
func (l *loader) zip(p string) error {
	f, info, err := openfile.Regular(p)
	if err != nil {
		return errPackRead
	}
	defer f.Close()
	z, err := zip.NewReader(f, info.Size())
	if err != nil {
		return errPackRead
	}
	var files []*zip.File
	for _, f := range z.File {
		if strings.HasSuffix(f.Name, ".json") {
			files = append(files, f)
		}
	}
	const batch = 4096 // what is held of advisories that are not wanted
	read := make([]*advisory, batch)
	for len(files) > 0 {
		n := min(batch, len(files))
		var next atomic.Int64
		var failed atomic.Bool
		var wg sync.WaitGroup
		for range runtime.GOMAXPROCS(0) {
			wg.Go(func() {
				for !failed.Load() && l.ctx.Err() == nil {
					i := int(next.Add(1)) - 1
					if i >= n {
						return
					}
					a, err := readZipped(files[i], l.max)
					if errors.Is(err, errPackRead) {
						failed.Store(true)
					}
					read[i] = a
				}
			})
		}
		wg.Wait()
		if err := l.ctx.Err(); err != nil {
			return err
		}
		if failed.Load() {
			return errPackRead
		}
		for _, a := range read[:n] {
			l.add(a)
		}
		files = files[n:]
	}
	return nil
}

// readZipped reads one advisory of a zip file. Its error is errPackRead when
// the zip file is damaged, and any other when the advisory is not usable.
func readZipped(f *zip.File, max int64) (*advisory, error) {
	r, err := f.Open()
	if err != nil {
		return nil, errPackRead
	}
	defer r.Close()
	src, err := io.ReadAll(io.LimitReader(r, max+1)) // to its end, so its checksum is checked
	if err != nil {
		return nil, errPackRead
	}
	if int64(len(src)) > max {
		return nil, errUnusable
	}
	return parseAdvisory(src)
}

// add counts an advisory, and keeps it when it is about a wanted package.
// One that cannot be used is nil; what it is about is not known, so it is
// counted as unreadable. So is one that is about a wanted package and has a
// part that does not parse. The data always has some broken entries, and
// those of packages nobody uses are no reason to stop a gate.
func (l *loader) add(a *advisory) {
	if a == nil {
		l.sum.Unreadable++
		return
	}
	l.sum.Advisories++
	if !a.withdrawn {
		l.all++
		if slices.ContainsFunc(a.affected, func(af affected) bool { return af.ecosystem == l.eco }) {
			l.named++
		}
	}
	if l.each != nil {
		l.each(a)
	}
	seen := map[string]bool{}
	broken := false
	for i, af := range a.affected {
		if !seen[af.ecosystem] {
			seen[af.ecosystem] = true
			l.pack.perEco[af.ecosystem]++
		}
		if af.ecosystem == ecosystemGo && l.belowWanted(af.name) {
			if strings.HasPrefix(a.id, "GO-") {
				l.goMods[af.name] = true // the Go database names modules, never packages
			} else {
				l.below = append(l.below, goEntry{a, i})
			}
		}
		k := key(af.ecosystem, af.name)
		if !l.want[k] {
			continue
		}
		broken = broken || af.broken
		if !seen[k] {
			seen[k] = true
			l.pack.index[k] = append(l.pack.index[k], a)
		}
	}
	if broken {
		a.counted = true
		l.sum.Unreadable++
	}
}

// belowWanted says whether name is a path below that of a wanted Go module.
func (l *loader) belowWanted(name string) bool {
	for m := path.Dir(name); m != "." && m != "/"; m = path.Dir(m) {
		if l.want[key(ecosystemGo, m)] {
			return true
		}
	}
	return false
}

// place gives each entry of l.below to the module that holds the package it
// names: the known module with the longest path that the path is below. It
// runs when all of the data is read, as the data itself names modules. A path
// that is a module of its own, or that is below another known module or
// another major version of this one, is not about the wanted module.
//
// Nothing says of the other paths that they are no module of their own, with
// versions of its own. So a finding by such an entry has a lower confidence,
// and one is only counted where it is more likely so: a path with a major
// version further down (client/v3), and malware, which is a whole module.
//
// A range without an end would blame every later version of the wanted module,
// with no upgrade to clear it. Such a range is left out after the version where
// the advisory says the known affected ones end, if it does (split); what is
// left out is counted (Summary.NoEnd) and named (engine.Result). Malware is not: all of its versions are meant.
func (l *loader) place() {
	for _, b := range l.below {
		af := b.a.affected[b.at]
		if l.goMods[af.name] {
			continue
		}
		m := path.Dir(af.name)
		for m != "." && m != "/" && !l.goMods[m] {
			m = path.Dir(m)
		}
		k := key(ecosystemGo, m)
		rest := strings.Split(strings.TrimPrefix(af.name, m+"/"), "/")
		if !l.want[k] || goMajorRe.MatchString(rest[0]) {
			continue
		}
		af.name, af.below = m, true
		af.unclear = b.a.malware || slices.ContainsFunc(rest, goMajorRe.MatchString)
		if !b.a.malware {
			closed, open := af.split()
			if len(open) > 0 {
				b.a.affected = append(b.a.affected, affected{ecosystem: af.ecosystem, name: m, ranges: open, below: true, endless: true})
			}
			af.ranges = closed
		}
		b.a.affected = append(b.a.affected, af)
		if af.broken && !b.a.counted {
			b.a.counted = true
			l.sum.Unreadable++
		}
		if !slices.Contains(l.pack.index[k], b.a) {
			l.pack.index[k] = append(l.pack.index[k], b.a)
		}
	}
}

// goMajorRe is the last element of the path of a Go module of major version 2
// or later.
var goMajorRe = regexp.MustCompile(`^v([2-9]|[1-9][0-9]+)$`)

// errUnusable marks an advisory file that is counted and not used.
var errUnusable = errors.New("dependency engine: an advisory file is not used")

// readAdvisory reads and parses one regular advisory file. A file over
// max is unusable; one that cannot be opened stops the load.
func readAdvisory(p string, d fs.DirEntry, max int64) (*advisory, error) {
	info, err := d.Info()
	if err != nil {
		return nil, errPackRead
	}
	if info.Size() > max {
		return nil, errUnusable
	}
	src, ok, err := readRegular(p, info, max)
	if err != nil {
		return nil, errPackRead
	}
	if !ok {
		return nil, errUnusable
	}
	return parseAdvisory(src)
}

// Tally is what a file of advisory data holds.
type Tally struct {
	Kinds      map[string]int // how many of each kind; kinds are the databases of the advisories
	Unreadable int            // advisories that cannot be used at all
	Broken     int            // advisories with a part that does not parse
}

// Total is how many entries the file has.
func (t Tally) Total() int {
	n := 0
	for _, k := range t.Kinds {
		n += k
	}
	return n
}

// CheckPack reads all of the advisory data in the zip file at p, as a scan
// does, and counts the advisories it has for ecosystem, by the first part of
// their IDs (GHSA, GO, MAL). A file where fewer than half of the advisories
// name ecosystem is ErrPackMixed.
func CheckPack(ctx context.Context, p, ecosystem string) (Tally, error) {
	t := Tally{Kinds: map[string]int{}}
	l := loader{ctx: ctx, max: DefaultMaxAdvisorySize, sum: &Summary{}, pack: &pack{perEco: map[string]int{}}}
	l.each = func(a *advisory) {
		if slices.ContainsFunc(a.affected, func(af affected) bool { return af.broken }) {
			t.Broken++
		}
		if slices.ContainsFunc(a.affected, func(af affected) bool { return af.ecosystem == ecosystem }) {
			kind, _, _ := strings.Cut(a.id, "-")
			t.Kinds[kind]++
		}
	}
	err := l.zipOf(p, ecosystem)
	if err != nil && err != ErrPackMixed {
		return Tally{}, err
	}
	if len(t.Kinds) == 0 {
		return Tally{}, errPackEcosystem
	}
	if err != nil {
		return Tally{}, err
	}
	t.Unreadable = l.sum.Unreadable
	return t, nil
}
