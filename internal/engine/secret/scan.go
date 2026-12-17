package secret

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sgnd/cops/internal/finding"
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
	if e.err != nil {
		return nil, Summary{}, e.err
	}
	if e.rules == nil {
		return nil, Summary{}, errors.New("secret engine: not made by New")
	}
	sum := Summary{UnknownKeys: e.rules.unknownKeys}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, Summary{}, errRoot
	}
	var ign map[string]bool
	if e.useIgnore {
		if ign, err = readIgnore(root, &sum); err != nil {
			return nil, Summary{}, err
		}
	}
	var set finding.Set
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			return errWalk
		}
		if d.IsDir() {
			// Only the root's own .git: a .git folder deeper down is
			// ordinary content another tool would not see either.
			if d.Name() == ".git" && filepath.Dir(p) == filepath.Clean(root) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			sum.NotRegular++
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return errPath
		}
		return e.scanFile(ctx, p, filepath.ToSlash(rel), d, ign, &set, &sum)
	})
	if walkErr != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, Summary{}, cerr
		}
		return nil, Summary{}, walkErr
	}
	return set.List(), sum, nil
}

// scanFile reads one file and adds its findings to set.
func (e *Engine) scanFile(ctx context.Context, p, rel string, d fs.DirEntry, ign map[string]bool, set *finding.Set, sum *Summary) error {
	if e.rules.skipsFile(rel) {
		sum.Allowed++
		return nil
	}
	info, err := d.Info()
	if err != nil {
		return errRead
	}
	if info.Size() > e.maxSize {
		// A large picture or archive is binary, as a small one is; only a
		// large text file is a file that should have been checked.
		head, _, err := readRegular(p, info, binaryWindow)
		if err != nil {
			return err
		}
		if isUTF16(head) {
			sum.Unsupported++
		} else if bytes.IndexByte(head, 0) >= 0 {
			sum.Binary++
		} else {
			sum.TooLarge++
		}
		return nil
	}
	content, ok, err := readRegular(p, info, e.maxSize)
	if err != nil {
		return err
	}
	if !ok {
		sum.TooLarge++
		return nil
	}
	if isUTF16(content) {
		sum.Unsupported++
		return nil
	}
	if bytes.IndexByte(content[:min(len(content), binaryWindow)], 0) >= 0 {
		sum.Binary++
		return nil
	}
	sum.Files++
	lower := bytes.ToLower(content)
	for _, r := range e.rules.rules {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.checkRule(r, rel, content, lower, ign, set, sum); err != nil {
			return err
		}
	}
	return nil
}

// isUTF16 says whether b starts with the byte-order mark of UTF-16. Such a
// file is text the rules cannot read yet, not a binary file.
func isUTF16(b []byte) bool {
	return bytes.HasPrefix(b, []byte{0xff, 0xfe}) || bytes.HasPrefix(b, []byte{0xfe, 0xff})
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
	f, err := os.Open(p)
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
func (e *Engine) checkRule(r *rule, rel string, content, lower []byte, ign map[string]bool, set *finding.Set, sum *Summary) error {
	if r.path != nil && !r.path.MatchString(rel) {
		return nil
	}
	if r.regex == nil {
		// A rule with a path only: the file is the finding.
		if e.rules.allows(r, rel, nil, nil, nil) {
			sum.Allowed++
			return nil
		}
		return e.add(r, rel, 1, nil, ign, set, sum)
	}
	if len(r.keywords) > 0 && !slices.ContainsFunc(r.keywords, func(k string) bool { return bytes.Contains(lower, []byte(k)) }) {
		return nil
	}
	matches := r.regex.FindAllSubmatchIndex(content, maxMatches+1)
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
		if e.rules.allows(r, rel, value, content[start:end], lineText) {
			sum.Allowed++
			continue
		}
		line += bytes.Count(content[lineAt:start], []byte{'\n'})
		lineAt = start
		if reported == e.maxRule {
			sum.Capped++
			continue
		}
		reported++
		if err := e.add(r, rel, line, value, ign, set, sum); err != nil {
			return err
		}
	}
	return nil
}

// add makes the finding, unless .gitleaksignore drops it.
func (e *Engine) add(r *rule, rel string, line int, value []byte, ign map[string]bool, set *finding.Set, sum *Summary) error {
	if ign[rel+":"+r.id+":"+strconv.Itoa(line)] {
		sum.Ignored++
		return nil
	}
	f, err := finding.NewSecret(e.key, r.id, rel, line, value)
	if err != nil {
		return errPath
	}
	f.Severity = finding.SeverityHigh
	f.Confidence = finding.ConfidenceMedium
	f.Engines = []string{Name}
	if err := set.Add(f); err != nil {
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
func (rs *Rules) allows(r *rule, rel string, value, match, line []byte) bool {
	for _, a := range r.allowlists {
		if a.allows(rel, value, match, line) {
			return true
		}
	}
	for _, a := range rs.global {
		if (len(a.only) == 0 || slices.Contains(a.only, r.id)) && a.allows(rel, value, match, line) {
			return true
		}
	}
	return false
}

// allows applies one allowlist. With OR any set check that holds is
// enough; with AND every set check must hold. A commit check never holds.
func (a *allowlist) allows(rel string, value, match, line []byte) bool {
	var checks []bool
	if a.commits {
		checks = append(checks, false)
	}
	if len(a.paths) > 0 {
		checks = append(checks, matchAny(a.paths, []byte(rel)))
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
