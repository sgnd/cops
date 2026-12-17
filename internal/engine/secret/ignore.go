package secret

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ignoreFile is the file of fingerprints to drop, at the scan root.
const ignoreFile = ".gitleaksignore"

const maxIgnoreFile = 1 << 20 // bytes

var errIgnore = errors.New("secret engine: the .gitleaksignore file cannot be read")

// readIgnore reads the .gitleaksignore file at root, if there is one, as a
// set of file:rule-id:line keys. A line with a commit in front is for the
// git history: it is a key of its own when that is scanned, and is counted in
// sum.IgnoreOther when not, as is a line of any other shape. A file that is there and cannot be read fails
// the scan: it would otherwise report findings a person dropped.
func readIgnore(root string, history bool, sum *Summary) (map[string]bool, error) {
	p := filepath.Join(root, ignoreFile)
	info, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxIgnoreFile {
		return nil, errIgnore
	}
	content, ok, err := readRegular(p, info, maxIgnoreFile)
	if err != nil || !ok {
		return nil, errIgnore
	}
	keys := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 4096), maxIgnoreFile)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		commit := ""
		if len(parts) == 4 && history {
			commit, parts = strings.ToLower(parts[0])+":", parts[1:]
		}
		if len(parts) != 3 {
			sum.IgnoreOther++
			continue
		}
		file := strings.TrimPrefix(filepath.ToSlash(strings.ReplaceAll(parts[0], `\`, "/")), "./")
		keys[commit+file+":"+parts[1]+":"+parts[2]] = true
	}
	if sc.Err() != nil {
		return nil, errIgnore
	}
	return keys, nil
}
