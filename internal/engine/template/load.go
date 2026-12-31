package template

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Loaded reports how a folder of templates was read, so a caller can say what
// it ran and what it left out.
type Loaded struct {
	Files        int      // the template files seen (.yaml and .yml)
	Refused      int      // the files the parser turned away or that could not be read
	RefusedFiles []string // the first MaxRefused of them, as slash paths below the folder; text from the folder
}

// MaxRefused is how many refused files Loaded names at most. Refused says how
// many there were.
const MaxRefused = 5

// LoadDir reads the template files under dir — its .yaml and .yml files, and
// those of its subfolders — and returns the ones that parsed and are safe to
// run, in path order. A file the parser refuses (a code template, an unknown
// or scripted protocol, or bytes that do not parse) or that cannot be read is
// counted in Loaded.Refused and left out: it is data cops will not run, and one
// bad file never stops a run. A symlink is never followed, so a template folder
// cannot reach a file outside itself. dir itself unreadable is an error.
func LoadDir(dir string) ([]*Template, Loaded, error) {
	var tmpls []*Template
	var l Loaded
	refuse := func(path string) {
		l.Refused++
		if rel, err := filepath.Rel(dir, path); err == nil && len(l.RefusedFiles) < MaxRefused {
			l.RefusedFiles = append(l.RefusedFiles, filepath.ToSlash(rel))
		}
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// The top folder not being readable is the one error LoadDir returns;
			// a single unreadable entry below it is counted and skipped.
			if path == dir {
				return err
			}
			refuse(path)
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
		data, err := os.ReadFile(path)
		if err != nil {
			refuse(path)
			return nil
		}
		t, err := Parse(data)
		if err != nil {
			refuse(path)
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
