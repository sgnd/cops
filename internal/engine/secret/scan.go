package secret

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/dependency"
	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/githistory"
	"github.com/sgnd/cops/internal/openfile"
)

// binaryWindow is how many leading bytes are read for a NUL byte, as git
// does.
const binaryWindow = 8000

// maxMatches bounds the matches of one rule the engine looks at in one
// file, so a file full of matches costs a bounded amount of memory. A file
// with more fails the scan: the matches not looked at may hold a secret.
const maxMatches = 100_000

// The scan's errors. They are fixed text: no path, no content.
var (
	errRoot    = errors.New("secret engine: the scan root is not a folder")
	errWalk    = errors.New("secret engine: a folder under the scan root cannot be read")
	errRead    = errors.New("secret engine: a file under the scan root cannot be read")
	errPath    = errors.New("secret engine: a file path cannot be made relative to the scan root")
	errMatches = errors.New("secret engine: a file has more matches of one rule than the engine looks at")
)

// Scan checks every file under root and returns the findings, merged by
// ID and sorted, and the summary. An error means the scan did not finish:
// it returns no findings.
func (e *Engine) Scan(ctx context.Context, root string) ([]finding.Finding, Summary, error) {
	fs, sum, _, err := e.scan(ctx, root)
	return fs, sum, err
}

// scan is Scan, and also returns the first engine.MaxInstalled folders
// passed over as installed, sorted.
func (e *Engine) scan(ctx context.Context, root string) ([]finding.Finding, Summary, []string, error) {
	if e.err != nil {
		return nil, Summary{}, nil, e.err
	}
	if e.rules == nil {
		return nil, Summary{}, nil, errors.New("secret engine: not made by New")
	}
	sum := Summary{UnknownKeys: e.rules.unknownKeys}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, Summary{}, nil, errRoot
	}
	tree, err := rootsOf(root)
	if err != nil {
		return nil, Summary{}, nil, errRoot
	}
	s := &tally{sum: &sum, set: &finding.Set{}}
	if e.useIgnore {
		if s.ign, err = readIgnore(root, e.history, &sum); err != nil {
			return nil, Summary{}, nil, err
		}
	}
	installed, err := dependency.OpenInstalled(root)
	if err != nil {
		return nil, Summary{}, nil, errRoot
	}
	defer installed.Close()
	envs := venvs{}
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			return errWalk
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return errPath
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			// Only the root's own git folder: a .git folder deeper down is
			// ordinary content another tool would not see either, and a folder
			// merely named .git with no HEAD is content a tool would see.
			if d.Name() == ".git" && filepath.Dir(p) == filepath.Clean(root) && isGitDir(p) {
				return fs.SkipDir
			}
			if installed.Folder(p, rel) {
				s.passOver(rel)
				return fs.SkipDir
			}
			return nil
		}
		// The skip rules come first, so a link they skip is allowed as a
		// file there is, wherever it points.
		if e.rules.skipsFile(rel) {
			sum.AllowedFiles++
			return nil
		}
		if !d.Type().IsRegular() {
			switch {
			case d.Type()&fs.ModeSymlink == 0 || !tree.outOf(p):
				sum.NotRegular++
			case envs.interpreter(root, rel):
				sum.VenvLinks++
			default:
				sum.OutOfRoot++
			}
			return nil
		}
		return e.scanFile(ctx, p, rel, d, s)
	})
	if walkErr != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, Summary{}, nil, cerr
		}
		return nil, Summary{}, nil, walkErr
	}
	if e.history {
		if err := e.scanHistory(ctx, root, s); err != nil {
			return nil, Summary{}, nil, err
		}
	}
	return s.set.List(), sum, s.installed(), nil
}

// venvMarkerMax is the largest pyvenv.cfg that marks a virtual environment;
// the one Python writes is a few lines.
const venvMarkerMax = 4 << 10

// venvs keeps, per folder (a slash path under the scan root), whether it is
// a Python virtual environment, so each pyvenv.cfg is read once.
type venvs map[string]bool

// interpreter says whether the link at rel, a slash path under root, is the
// interpreter of a Python virtual environment below root: directly under
// bin/ and named python, python3, python3.N or pypy*, or directly under
// Scripts/ and named python*.exe.
func (v venvs) interpreter(root, rel string) bool {
	dir, name := path.Split(rel)
	dir = strings.TrimSuffix(dir, "/")
	switch path.Base(dir) {
	case "bin":
		minor, ok := strings.CutPrefix(name, "python3.")
		if name != "python" && name != "python3" && !(ok && digits(minor)) && !strings.HasPrefix(name, "pypy") {
			return false
		}
	case "Scripts":
		if !strings.HasPrefix(name, "python") || !strings.HasSuffix(name, ".exe") {
			return false
		}
	default:
		return false
	}
	env := path.Dir(dir)
	if env == "." {
		return false // the scan root is never taken for a virtual environment
	}
	is, asked := v[env]
	if !asked {
		is = isVenv(filepath.Join(root, filepath.FromSlash(env)))
		v[env] = is
	}
	return is
}

// digits says whether s is one or more ASCII digits.
func digits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// isGitDir says whether the folder dir is a git repository's metadata, by the
// HEAD file git keeps at its top. A folder merely named .git, with no HEAD, is
// content, so it is walked and its files are scanned.
func isGitDir(dir string) bool {
	info, err := os.Lstat(filepath.Join(dir, "HEAD"))
	return err == nil && info.Mode().IsRegular()
}

// isVenv says whether the folder dir is a Python virtual environment: it
// holds a regular file pyvenv.cfg of at most venvMarkerMax bytes with a
// home line that names a folder. Its name does not decide.
func isVenv(dir string) bool {
	p := filepath.Join(dir, "pyvenv.cfg")
	info, err := os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() || info.Size() > venvMarkerMax {
		return false
	}
	b, whole, err := readRegular(p, info, venvMarkerMax)
	if err != nil || !whole {
		return false
	}
	for line := range strings.Lines(string(b)) {
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "home" && strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

// roots is the scan root as given and with its links resolved, each
// absolute and clean.
type roots struct {
	given, real string
}

func rootsOf(root string) (roots, error) {
	given, err := filepath.Abs(root)
	if err != nil {
		return roots{}, err
	}
	real, err := filepath.EvalSymlinks(given)
	if err != nil {
		return roots{}, err
	}
	return roots{given, real}, nil
}

// outOf says whether the link at p points out of the scan root. Its target,
// resolved, is compared with the resolved root. A link that does not
// resolve (its target is missing, or links loop) is judged by the path it
// holds, from the root as given.
func (r roots) outOf(p string) bool {
	abs, err := filepath.Abs(p)
	if err != nil {
		return true
	}
	if target, err := filepath.EvalSymlinks(abs); err == nil {
		return !within(r.real, target)
	}
	to, err := os.Readlink(abs)
	if err != nil {
		return true
	}
	if !filepath.IsAbs(to) {
		to = filepath.Join(filepath.Dir(abs), to)
	}
	return !within(r.given, to)
}

// within says whether p is root or below it; both are absolute.
func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// tally is what one Scan gathers.
type tally struct {
	ign    map[string]bool
	set    *finding.Set
	sum    *Summary
	past   map[string]bool // the findings that have a place in the history
	passed map[string]bool // the folders of installed packages passed over
	dull   dullLines
}

// passOver counts the folder of installed packages at dir, a slash path
// under the scan root, once a scan, in the folder and in the history.
func (s *tally) passOver(dir string) {
	if s.passed == nil {
		s.passed = map[string]bool{}
	}
	if !s.passed[dir] {
		s.passed[dir] = true
		s.sum.Installed++
	}
}

// installed is the first engine.MaxInstalled folders passed over, sorted.
// A folder whose name the report cannot hold, as one that is not UTF-8 in
// the history, is counted and not named.
func (s *tally) installed() []string {
	dirs := slices.DeleteFunc(slices.Sorted(maps.Keys(s.passed)), func(d string) bool { return !engine.InstalledFolder(d) })
	return dirs[:min(len(dirs), engine.MaxInstalled)]
}

// place is where a text is: a path, and the commit for one from the history.
type place struct {
	file, commit string
}

// scanHistory checks every version of every file the history holds. A
// secret that stays in a file through many versions has one place there:
// the first version that held it.
func (e *Engine) scanHistory(ctx context.Context, root string, s *tally) error {
	repo, err := githistory.Open(root)
	if err != nil {
		return err
	}
	defer repo.Close()
	s.past = map[string]bool{}
	// A node_modules folder is passed over at a commit where it is a folder
	// of installed packages. Composer's folders are not known there: they
	// depend on what Composer wrote into its vendor-dir, which a commit
	// rarely holds, so they are read.
	pass := func(dir string, beside func(string) bool) bool {
		if path.Base(dir) == "node_modules" && dependency.NodeModulesInstalled(beside) {
			s.passOver(dir)
			return true
		}
		return false
	}
	st, err := repo.Each(ctx, pass, func(v githistory.Version) error {
		if e.rules.skipsFile(v.Path) {
			s.sum.AllowedFiles++
			return nil
		}
		content, ok, err := v.Read(e.maxSize, binaryWindow)
		if err != nil {
			return err
		}
		if !ok {
			s.sum.notRead(content, v.Path)
			return nil
		}
		return e.checkContent(ctx, place{v.Path, v.Commit}, content, &s.sum.Versions, s)
	})
	if err != nil {
		return err
	}
	s.sum.Commits = st.Commits
	s.sum.Missing = st.Missing
	s.sum.NotRegular += st.Submodules
	return nil
}

// notRead counts a file over the size limit by its first bytes and its
// name. A large picture or archive is binary, as a small one is; only a
// large text file is a file that should have been checked.
func (sum *Summary) notRead(head []byte, file string) {
	switch _, form := textsOf(head); {
	case form == formUTF32:
		sum.Unsupported++
	case form == formBinary && !namedText(file, head):
		sum.Binary++
	default:
		sum.TooLarge++
	}
}

// scanFile reads one file that the skip rules do not skip and adds its
// findings to set.
func (e *Engine) scanFile(ctx context.Context, p, rel string, d fs.DirEntry, s *tally) error {
	info, err := d.Info()
	if err != nil {
		return errRead
	}
	if info.Size() > e.maxSize {
		head, _, err := readRegular(p, info, binaryWindow)
		if err != nil {
			return err
		}
		s.sum.notRead(head, rel)
		return nil
	}
	content, ok, err := readRegular(p, info, e.maxSize)
	if err != nil {
		return err
	}
	if !ok {
		s.sum.TooLarge++
		return nil
	}
	return e.checkContent(ctx, place{file: rel}, content, &s.sum.Files, s)
}

// checkContent runs the rules over one file and counts it in read. A file
// that is binary is not checked: it is counted binary, or unreadable when
// its name says it holds text. Text in UTF-32 is counted unsupported, and
// UTF-16 text with U+0000 unreadable.
func (e *Engine) checkContent(ctx context.Context, at place, content []byte, read *int, s *tally) error {
	texts, form := textsOf(content)
	switch {
	case form == formUTF32:
		s.sum.Unsupported++
		return nil
	case form == formNULText, form == formBinary && namedText(at.file, content):
		s.sum.Unreadable++
		return nil
	case form == formBinary:
		s.sum.Binary++
		return nil
	}
	*read++
	for _, text := range texts {
		lower := bytes.ToLower(text)
		for _, r := range e.rules.rules {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := e.checkRule(r, at, text, lower, s); err != nil {
				return err
			}
		}
	}
	return nil
}

// form is what textsOf makes of a file's content.
type form int

const (
	formText    form = iota // text the rules run over
	formBinary              // a NUL byte in the first binaryWindow bytes
	formNULText             // UTF-16 whose text has U+0000 in its first binaryWindow bytes
	formUTF32               // the byte-order mark of UTF-32, which no rule reads
)

// textsOf returns the texts the rules run over, and the form of content.
// Content is binary with a NUL byte in its first binaryWindow bytes, as git
// decides. UTF-8 loses its byte-order mark. UTF-16 gives two texts: the
// text decoded to UTF-8, and the content as it is, so plain text put among
// the UTF-16 is checked too.
func textsOf(content []byte) ([][]byte, form) {
	if bytes.HasPrefix(content, []byte{0xff, 0xfe, 0, 0}) || bytes.HasPrefix(content, []byte{0, 0, 0xfe, 0xff}) {
		return nil, formUTF32
	}
	if order, units, ok := utf16Units(content); ok {
		text := decodeUTF16(units, order)
		if bytes.IndexByte(text[:min(len(text), binaryWindow)], 0) >= 0 {
			return nil, formNULText
		}
		return [][]byte{text, content}, formText
	}
	text := bytes.TrimPrefix(content, []byte{0xef, 0xbb, 0xbf})
	if bytes.IndexByte(text[:min(len(text), binaryWindow)], 0) >= 0 {
		return nil, formBinary
	}
	return [][]byte{text}, formText
}

// utf16Units says whether content is UTF-16, in which byte order, and returns
// its code units without the byte-order mark. With no mark, content is
// UTF-16 when, in its first binaryWindow bytes, at least half the code
// units have a zero byte on one side, at least eight times as many as on
// the other side, and no unit is zero on both: text mostly in a Latin
// script, as source and configuration files are.
func utf16Units(content []byte) (binary.ByteOrder, []byte, bool) {
	switch {
	case bytes.HasPrefix(content, []byte{0xff, 0xfe}):
		return binary.LittleEndian, content[2:], true
	case bytes.HasPrefix(content, []byte{0xfe, 0xff}):
		return binary.BigEndian, content[2:], true
	}
	w := content[:min(len(content), binaryWindow)&^1]
	n := len(w) / 2
	if n == 0 {
		return nil, nil, false
	}
	first, second := 0, 0 // units whose first or second byte is zero
	for i := 0; i < len(w); i += 2 {
		switch {
		case w[i] == 0 && w[i+1] == 0:
			return nil, nil, false
		case w[i] == 0:
			first++
		case w[i+1] == 0:
			second++
		}
	}
	switch {
	case second*2 >= n && first*8 <= second:
		return binary.LittleEndian, content, true
	case first*2 >= n && second*8 <= first:
		return binary.BigEndian, content, true
	}
	return nil, nil, false
}

// decodeUTF16 decodes the code units in b to UTF-8. A surrogate without its
// pair becomes U+FFFD, and an odd last byte is dropped.
func decodeUTF16(b []byte, order binary.ByteOrder) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i+1 < len(b); i += 2 {
		r := rune(order.Uint16(b[i:]))
		if utf16.IsSurrogate(r) && i+3 < len(b) {
			if pair := utf16.DecodeRune(r, rune(order.Uint16(b[i+2:]))); pair != utf8.RuneError {
				r = pair
				i += 2
			}
		}
		out = utf8.AppendRune(out, r)
	}
	return out
}

// textExts are the extensions of files that hold text: source code,
// configuration, environment files, and keys and certificates in PEM. A NUL
// byte does not make such a file binary.
var textExts = map[string]bool{
	".c": true, ".cc": true, ".cpp": true, ".cs": true, ".css": true, ".dart": true,
	".go": true, ".h": true, ".hpp": true, ".htm": true, ".html": true, ".java": true,
	".js": true, ".jsx": true, ".kt": true, ".kts": true, ".lua": true, ".m": true,
	".mjs": true, ".cjs": true, ".php": true, ".pl": true, ".ps1": true, ".py": true,
	".r": true, ".rb": true, ".rs": true, ".scala": true, ".sh": true, ".bash": true,
	".zsh": true, ".sql": true, ".swift": true, ".ts": true, ".tsx": true, ".vue": true,
	".svelte": true,
	".cfg":    true, ".conf": true, ".config": true, ".env": true, ".gradle": true,
	".hcl": true, ".ini": true, ".json": true, ".properties": true, ".tf": true,
	".tfvars": true, ".toml": true, ".xml": true, ".yaml": true, ".yml": true,
	".npmrc": true, ".netrc": true, ".pgpass": true, ".htpasswd": true,
	".pem": true, ".key": true, ".pub": true, ".asc": true, ".p8": true,
	".txt": true, ".md": true, ".csv": true,
	".tfstate": true, ".ppk": true, ".ovpn": true, ".ipynb": true, ".log": true,
}

// textNames are the names, in lower case, of files that hold keys,
// credentials or configuration and often have no extension.
var textNames = map[string]bool{
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
	"credentials": true, ".envrc": true, ".pypirc": true, ".git-credentials": true,
	".netrc": true, ".npmrc": true, ".dockercfg": true, "kubeconfig": true,
	"dockerfile": true,
}

// certExts are the extensions of certificates, which are PEM text or DER.
var certExts = map[string]bool{".crt": true, ".cer": true, ".der": true}

// namedText says whether a file holds text by its name or its first bytes,
// head: one of textNames or textExts, in any case; an environment file
// such as .env.local; a PEM header in the first binaryWindow bytes; or a
// certificate name, unless its first byte is that of DER (0x30).
func namedText(file string, head []byte) bool {
	base := strings.ToLower(path.Base(file))
	ext := path.Ext(base)
	switch {
	case textNames[base], textExts[ext], strings.HasPrefix(base, ".env."):
		return true
	case bytes.Contains(head[:min(len(head), binaryWindow)], []byte("-----BEGIN ")):
		return true
	}
	return certExts[ext] && (len(head) == 0 || head[0] != 0x30)
}

// readRegular reads the file at p, which the walk saw as info. It refuses
// a file that was swapped for another (a link, say) since the walk. It
// returns at most max bytes, and false when the file has more.
func readRegular(p string, info fs.FileInfo, max int64) ([]byte, bool, error) {
	// Look again right before the open, so a file swapped for a link or a
	// pipe since the walk is not opened; the check after the open catches
	// a swap in between.
	if again, err := os.Lstat(p); err != nil || !again.Mode().IsRegular() || !os.SameFile(info, again) {
		return nil, false, errRead
	}
	f, err := openfile.Open(p)
	if err != nil {
		return nil, false, errRead
	}
	defer f.Close()
	now, err := f.Stat()
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(info, now) {
		return nil, false, errRead
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, false, errRead
	}
	if int64(len(b)) > max {
		return b[:max], false, nil
	}
	return b, true, nil
}

// checkRule runs one rule over one file. The matched value is a local of
// the loop below and leaves it only as finding.NewSecret's fingerprint.
func (e *Engine) checkRule(r *rule, at place, content, lower []byte, s *tally) error {
	if r.path != nil && !r.path.MatchString(at.file) {
		return nil
	}
	if r.regex == nil {
		// A rule with a path only: the file is the finding.
		if e.rules.allows(r, at, nil, nil, nil) {
			s.sum.AllowedFiles++
			return nil
		}
		return e.add(r, at, 1, nil, new(int), s)
	}
	if len(r.keywords) > 0 && !slices.ContainsFunc(r.keywords, func(k string) bool { return bytes.Contains(lower, []byte(k)) }) {
		return nil
	}
	matches := s.find(r, content)
	if len(matches) > maxMatches {
		return errMatches
	}
	// The cap counts reported findings only, so matches the entropy or an
	// allowlist drops cannot use it up in front of a real value.
	reported := 0
	lineAt, line := 0, 1 // line is the number of the line at byte lineAt
	for _, m := range matches {
		value := secretOf(r, content, m)
		if len(value) == 0 {
			continue
		}
		if r.entropy > 0 && entropy(value) <= r.entropy {
			continue
		}
		start, end := m[0], m[1]
		var lineText []byte // read only by an allowlist on the line
		if r.needLine {
			lineText = lineOf(content, start, end)
		}
		if e.rules.allows(r, at, value, content[start:end], lineText) {
			s.sum.Allowed++
			continue
		}
		line += bytes.Count(content[lineAt:start], []byte{'\n'})
		lineAt = start
		if err := e.add(r, at, line, value, &reported, s); err != nil {
			return err
		}
	}
	return nil
}

// add makes the finding, unless .gitleaksignore drops it, the history has it
// already, or the rule has reported as many as it may in this file.
func (e *Engine) add(r *rule, at place, line int, value []byte, reported *int, s *tally) error {
	key := at.file + ":" + r.id + ":" + strconv.Itoa(line)
	if s.ign[key] || at.commit != "" && s.ign[at.commit+":"+key] {
		s.sum.Ignored++
		return nil
	}
	f, err := finding.NewSecret(e.key, r.id, at.file, line, value)
	if err != nil {
		return errPath
	}
	if at.commit != "" {
		if s.past[f.ID] {
			return nil
		}
		f.Locations[0].Commit = at.commit
	}
	if *reported == e.maxRule {
		s.sum.Capped++
		return nil
	}
	*reported++
	if at.commit != "" {
		s.past[f.ID] = true
	}
	f.Severity = finding.SeverityHigh
	f.Confidence = finding.ConfidenceMedium
	if r.generic {
		f.Confidence = finding.ConfidenceLow
	}
	f.Engines = []string{Name}
	if err := s.set.Add(f); err != nil {
		return errors.New("secret engine: two findings with one ID do not merge")
	}
	return nil
}

// secretOf is the value of a match: the secretGroup when set, else the
// first group that matched something, else the whole match.
func secretOf(r *rule, content []byte, m []int) []byte {
	group := func(i int) []byte {
		if 2*i+1 >= len(m) || m[2*i] < 0 {
			return nil
		}
		return content[m[2*i]:m[2*i+1]]
	}
	if r.secretGroup > 0 {
		return group(r.secretGroup)
	}
	for i := 1; 2*i < len(m); i++ {
		if v := group(i); len(v) > 0 {
			return v
		}
	}
	return group(0)
}

// lineOf is the whole line, or lines, a match stands on.
func lineOf(content []byte, start, end int) []byte {
	from := bytes.LastIndexByte(content[:start], '\n') + 1
	to := len(content)
	if i := bytes.IndexByte(content[end:], '\n'); i >= 0 {
		to = end + i
	}
	return content[from:to]
}

// entropy is the Shannon entropy of b, in bits per byte.
func entropy(b []byte) float64 {
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// skipsFile says whether a global allowlist for every rule lets the whole
// file through by its path alone.
func (rs *Rules) skipsFile(rel string) bool {
	for _, a := range rs.global {
		if len(a.only) == 0 && !a.and && matchAny(a.paths, []byte(rel)) {
			return true
		}
	}
	return false
}

// allows says whether an allowlist of the rule, or a global one for it,
// lets a match through. value, match and line are nil for a rule with a
// path only.
func (rs *Rules) allows(r *rule, at place, value, match, line []byte) bool {
	for _, a := range r.allowlists {
		if a.allows(at, value, match, line) {
			return true
		}
	}
	for _, a := range rs.global {
		if (len(a.only) == 0 || slices.Contains(a.only, r.id)) && a.allows(at, value, match, line) {
			return true
		}
	}
	return false
}

// allows applies one allowlist. With OR any set check that holds is
// enough; with AND every set check must hold. A commit check never holds for
// a file of the folder.
func (a *allowlist) allows(at place, value, match, line []byte) bool {
	var checks []bool
	if len(a.commits) > 0 {
		checks = append(checks, at.commit != "" && slices.Contains(a.commits, at.commit))
	}
	if len(a.paths) > 0 {
		checks = append(checks, matchAny(a.paths, []byte(at.file)))
	}
	if len(a.regexes) > 0 {
		t := value
		switch a.target {
		case targetMatch:
			t = match
		case targetLine:
			t = line
		}
		checks = append(checks, t != nil && matchAny(a.regexes, t))
	}
	if len(a.stopwords) > 0 {
		lv := strings.ToLower(string(value))
		checks = append(checks, value != nil && slices.ContainsFunc(a.stopwords, func(w string) bool { return strings.Contains(lv, w) }))
	}
	if a.and {
		return len(checks) > 0 && !slices.Contains(checks, false)
	}
	return slices.Contains(checks, true)
}

func matchAny(res []*regexp.Regexp, b []byte) bool {
	return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.Match(b) })
}
