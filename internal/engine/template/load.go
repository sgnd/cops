package template

import (
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/sgnd/cops/internal/openfile"
)

// Loaded reports how a folder of templates was read, so a caller can say what
// it ran and what it left out.
type Loaded struct {
	Files        int       // the template files seen (.yaml and .yml)
	Refused      int       // the files the parser turned away or that could not be read
	RefusedFiles []Refusal // the first MaxRefused of them
}

// Refusal is one file that was left out.
type Refusal struct {
	Name   string // a slash path below the folder; text from the folder
	Reason string // fixed text, at most with the name of a key
}

// MaxRefused is how many refused files Loaded names at most. Refused says how
// many there were.
const MaxRefused = 5

// LoadDir reads the template files under dir — its .yaml and .yml files, and
// those of its subfolders — and returns the ones that parsed and are safe to
// run, in path order. A file the parser refuses (a code template, an unknown
// protocol, a key it does not carry out, or bytes that do not parse) or that
// cannot be read is counted in Loaded.Refused and left out: it is data cops will not run, and one
// bad file never stops a run. A symlink is never followed, so a template folder
// cannot reach a file outside itself. dir itself unreadable is an error.
func LoadDir(dir string) ([]*Template, Loaded, error) {
	var tmpls []*Template
	var l Loaded
	refuse := func(path, reason string) {
		l.Refused++
		if rel, err := filepath.Rel(dir, path); err == nil && len(l.RefusedFiles) < MaxRefused {
			l.RefusedFiles = append(l.RefusedFiles, Refusal{filepath.ToSlash(rel), reason})
		}
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// The top folder not being readable is the one error LoadDir returns;
			// a single unreadable entry below it is counted and skipped.
			if path == dir {
				return err
			}
			refuse(path, "it cannot be read")
			return nil
		}
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow a symlink out of the folder
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		l.Files++
		data, err := readFile(path)
		if err != nil {
			refuse(path, "it cannot be read")
			return nil
		}
		t, err := Parse(data)
		if err != nil {
			refuse(path, reason(err))
			return nil
		}
		tmpls = append(tmpls, t)
		return nil
	})
	if err != nil {
		return nil, Loaded{}, err
	}
	return tmpls, l, nil
}

// readFile reads the regular file at path; a pipe, a socket or a device is an
// error.
func readFile(path string) ([]byte, error) {
	f, _, err := openfile.Regular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// reason is the text of a Parse error for a person. What the parser of YAML
// says holds text from the file, so it is left out.
func reason(err error) string {
	if errors.Is(err, ErrBadTemplate) {
		err = ErrBadTemplate
	}
	return strings.TrimPrefix(err.Error(), "template: ")
}
