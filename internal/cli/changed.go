package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"

	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/out"
)

// maxChangedPaths bounds the list a changed-files run reads, so a huge or
// hostile file cannot grow the set without limit.
const maxChangedPaths = 1_000_000

// maxChangedLine bounds one line of the changed-files list. A path longer
// than this is refused rather than read.
const maxChangedLine = 4096

// changedComment marks a line to skip, so a list can carry a note.
const changedComment = '#'

// loadChangedList reads the list of changed files from a file, or from
// standard input when the path is "-". The caller (a CI recipe or a git
// hook) produces the list with git; cops never runs git itself.
func loadChangedList(pathArg string) (map[string]bool, *out.Error) {
	var r io.Reader
	if pathArg == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(pathArg)
		if err != nil {
			return nil, out.Errf(out.ExitNotFound, "NOT_FOUND", "give the path of a file that lists the changed files, one per line, or - to read them from standard input", "the changed-files list could not be read: %v", err)
		}
		defer f.Close()
		r = f
	}
	set, err := parseChangedList(r)
	if err != nil {
		return nil, out.Errf(out.ExitError, "CHANGED", "give at most a million changed files, each path at most 4096 bytes", "the changed-files list could not be read: %v", err)
	}
	return set, nil
}

// parseChangedList reads one path per line into a set, each relative to the
// scan target and in slash form. It skips blank lines and lines that start
// with '#', trims spaces, cleans each path, and drops a path that is
// absolute or that leads out of the scan target: such a path can never be a
// finding's location, which is always inside the target.
func parseChangedList(r io.Reader) (map[string]bool, error) {
	return parseChangedListN(r, maxChangedPaths)
}

// parseChangedListN is parseChangedList with the cap given, so a test can
// reach it without building a list of a million lines.
func parseChangedListN(r io.Reader, limit int) (map[string]bool, error) {
	set := make(map[string]bool)
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 0, maxChangedLine), maxChangedLine)
	for s.Scan() {
		p := normalisePath(s.Text())
		if p == "" {
			continue
		}
		set[p] = true
		if len(set) > limit {
			return nil, errTooManyChanged
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	return set, nil
}

// errTooManyChanged is returned when the list holds more paths than
// maxChangedPaths.
var errTooManyChanged = &changedError{"too many changed files"}

type changedError struct{ msg string }

func (e *changedError) Error() string { return e.msg }

// normalisePath turns one line of a changed-files list into a clean,
// slash-form, scan-relative path, or "" for a line to ignore (blank, a
// comment, the target itself, or a path that is absolute or leads out of
// the target).
func normalisePath(line string) string {
	line = trimSpace(line)
	if line == "" || line[0] == changedComment {
		return ""
	}
	p := path.Clean(filepath.ToSlash(line))
	if p == "." || p[0] == '/' || hasDotDotPrefix(p) {
		return ""
	}
	return p
}

// hasDotDotPrefix reports whether a cleaned slash path starts with a
// parent-directory step, so it leads out of the scan target.
func hasDotDotPrefix(p string) bool {
	return p == ".." || len(p) >= 3 && p[0:3] == "../"
}

// trimSpace removes leading and trailing ASCII spaces and tabs. The paths
// git writes have no other surrounding whitespace.
func trimSpace(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}

// changedNote describes a changed-files run and what it still gates. n is
// the number of files the run was limited to.
func changedNote(n int) string {
	file := "files"
	if n == 1 {
		file = "file"
	}
	return fmt.Sprintf("changed-files scope: only findings in the %d %s you listed are shown and gated; a kind that failed or left something out still fails the gate", n, file)
}

// keepChanged returns the findings that sit in one of the changed files: a
// finding is kept when any of its places names a file in the set. A finding
// with no file place, or only files outside the set, is left out, so a
// changed-files run reports only what the change touched.
func keepChanged(fs []finding.Finding, changed map[string]bool) []finding.Finding {
	kept := make([]finding.Finding, 0, len(fs))
	for _, f := range fs {
		for _, l := range f.Locations {
			if l.File == "" {
				continue
			}
			if changed[path.Clean(filepath.ToSlash(l.File))] {
				kept = append(kept, f)
				break
			}
		}
	}
	return kept
}
