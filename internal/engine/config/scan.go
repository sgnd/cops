package config

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/openfile"
)

// The scan's errors. They are fixed text: no path, no name, no content.
var (
	errRoot  = errors.New("config engine: the scan root is not a folder")
	errWalk  = errors.New("config engine: a folder under the scan root cannot be read")
	errRead  = errors.New("config engine: a file under the scan root cannot be read")
	errPath  = errors.New("config engine: a file path cannot be made relative to the scan root")
	errMerge = errors.New("config engine: two findings with one ID do not merge")
	errRule  = errors.New("config engine: a check names a rule that is not in the list")

	errDockerfile = errors.New("config engine: a Dockerfile does not parse")
	errWorkflow   = errors.New("config engine: a workflow file does not parse")
	errBudget     = errors.New("config engine: a workflow file expands past the node, byte or depth limit")

	errUnsupported = errors.New("config engine: no file was read, and the scan root has files of the kind the engine does not read")
	errSkipped     = errors.New("config engine: no file was read, and files of the kind were skipped for their size or as links")
)

// maxFindingsPerFile caps the findings of one file; the rest are counted
// as capped.
const maxFindingsPerFile = 1000

// sniffSize is how many leading bytes of a YAML or JSON file are read to
// tell a Kubernetes manifest or a CloudFormation template.
const sniffSize = 64 << 10

// fileClass is what the walk makes of a file.
type fileClass int

const (
	classNone fileClass = iota
	classDockerfile
	classWorkflow
	classGitLab
	classUnsupportedIaC
	classUnsupportedCI
	classSniff // a YAML or JSON file that may be unsupported infrastructure code
)

// unsupportedCI are files of other CI systems, in lower case, by path
// relative to their folder.
var unsupportedCI = map[string]bool{
	".gitlab-ci.yaml": true, "jenkinsfile": true,
	"azure-pipelines.yml": true, "azure-pipelines.yaml": true,
	"bitbucket-pipelines.yml": true, "bitbucket-pipelines.yaml": true,
}

// unsupportedIaC are infrastructure files by name, in lower case.
var unsupportedIaC = map[string]bool{
	"chart.yaml": true, "chart.yml": true,
	"kustomization.yaml": true, "kustomization.yml": true, "kustomization": true,
}

// classify says what the file at rel (relative to the root, with forward
// slashes) is. Names match without case.
func classify(rel string) fileClass {
	base := path.Base(rel)
	name := strings.ToLower(base)
	dir := path.Dir(rel)
	ext := path.Ext(name)
	yaml := ext == ".yml" || ext == ".yaml"
	switch {
	case path.Base(dir) == "workflows" && path.Base(path.Dir(dir)) == ".github" && yaml:
		if ext != path.Ext(base) {
			return classUnsupportedCI // GitHub reads only a lower-case extension
		}
		return classWorkflow
	case strings.EqualFold(path.Base(dir), "workflows") && strings.EqualFold(path.Base(path.Dir(dir)), ".github") && yaml:
		return classUnsupportedCI // a folder named in another case is not read by GitHub
	case name == ".gitlab-ci.yml" && base != name:
		return classUnsupportedCI // GitLab reads the name in lower case only
	case strings.HasSuffix(base, ".gitlab-ci.yml"):
		return classGitLab
	case unsupportedCI[name], (name == "action.yml" || name == "action.yaml"):
		return classUnsupportedCI // other CI systems, and composite actions
	case strings.EqualFold(path.Base(dir), ".circleci") && (name == "config.yml" || name == "config.yaml"):
		return classUnsupportedCI
	case unsupportedIaC[name], ext == ".tf", ext == ".tfvars", strings.HasSuffix(name, ".tf.json"),
		strings.HasSuffix(name, ".tfvars.json"), ext == ".hcl", composeRe.MatchString(name):
		return classUnsupportedIaC
	}
	if c := dockerfileClass(name); c != classNone {
		return c
	}
	switch ext {
	case ".yml", ".yaml", ".json", ".template":
		return classSniff
	}
	return classNone
}

// composeRe is a Compose file name, in lower case.
var composeRe = regexp.MustCompile(`^(?:docker-)?compose(?:[._-][a-z0-9._-]*)?\.ya?ml$`)

// dockerfileRe is a Dockerfile name, in lower case: Dockerfile or
// Containerfile alone, with a suffix after . - or _, or after a prefix and
// one of them.
var dockerfileRe = regexp.MustCompile(`^(?:(?:dockerfile|containerfile)(?:[._-].+)?|.+[._-](?:dockerfile|containerfile))$`)

// dockerfileClass says whether name (in lower case) is a Dockerfile, a
// Dockerfile template or another file whose name says Dockerfile
// (unsupported, so a kind that read none of them does not look clean), or
// neither. Documentation and scripts about Dockerfiles are neither.
func dockerfileClass(name string) fileClass {
	if !strings.Contains(name, "dockerfile") && !strings.Contains(name, "containerfile") {
		return classNone
	}
	switch path.Ext(name) {
	case ".md", ".markdown", ".txt", ".rst", ".adoc", ".html", ".sh", ".bash", ".ps1", ".bat",
		".py", ".js", ".ts", ".go", ".rb", ".pl", ".java", ".json", ".yml", ".yaml", ".toml",
		".bak", ".orig", ".swp", ".patch", ".diff":
		return classNone
	case ".j2", ".jinja", ".jinja2", ".tmpl", ".tpl", ".template", ".erb", ".in", ".gotmpl":
		return classUnsupportedIaC
	}
	if dockerfileRe.MatchString(name) {
		return classDockerfile
	}
	return classUnsupportedIaC
}

// The shapes of infrastructure files other engines will read, in the
// first sniffSize bytes of a YAML or JSON file.
var (
	k8sAPIRe  = regexp.MustCompile(`(?m)^["']?apiVersion["']?\s*:\s*\S|"apiVersion"\s*:\s*"`)
	k8sKindRe = regexp.MustCompile(`(?m)^["']?kind["']?\s*:\s*\S|"kind"\s*:\s*"`)
	cfnRe     = regexp.MustCompile(`AWSTemplateFormatVersion|Type["']?\s*:\s*["']?AWS::`)
)

// sniffIaC says whether head, the start of a YAML or JSON file, looks like
// a Kubernetes manifest or a CloudFormation template.
func sniffIaC(head []byte) bool {
	return (k8sAPIRe.Match(head) && k8sKindRe.Match(head)) || cfnRe.Match(head)
}

// kindOf is the kind a class of file belongs to, or "" for none.
func kindOf(c fileClass) finding.Kind {
	switch c {
	case classDockerfile, classUnsupportedIaC, classSniff:
		return finding.KindIaC
	case classWorkflow, classGitLab, classUnsupportedCI:
		return finding.KindWorkflow
	}
	return ""
}

// Scan reads the files of the engine's kind under root and returns the
// findings, merged by ID and sorted, and the summary. An error means the
// scan did not finish: it returns no findings.
func (e *Engine) Scan(ctx context.Context, root string) ([]finding.Finding, Summary, error) {
	if e.err != nil {
		return nil, Summary{}, e.err
	}
	if e.maxSize <= 0 || (e.kind != finding.KindIaC && e.kind != finding.KindWorkflow) {
		return nil, Summary{}, errors.New("config engine: not made by NewIaC or NewWorkflow")
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, Summary{}, errRoot
	}
	clean := filepath.Clean(root)
	var (
		sum Summary
		set finding.Set
		gl  []string // GitLab CI files, read after the walk
	)
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			return errWalk
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || (d.Name() == ".git" && filepath.Dir(p) == clean) {
				return fs.SkipDir
			}
			return nil
		}
		r, err := filepath.Rel(root, p)
		if err != nil {
			return errPath
		}
		rel := filepath.ToSlash(r)
		class := classify(rel)
		if kindOf(class) != e.kind {
			return nil
		}
		switch class {
		case classUnsupportedIaC, classUnsupportedCI:
			sum.Unsupported++
			return nil
		}
		if !d.Type().IsRegular() {
			if class != classSniff {
				sum.NotRegular++
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return errRead
		}
		if class == classSniff {
			head, err := readHead(p, info, sniffSize)
			if err != nil {
				return err
			}
			if sniffIaC(head) {
				sum.Unsupported++
			}
			return nil
		}
		if class == classGitLab {
			gl = append(gl, rel)
			return nil
		}
		if info.Size() > e.maxSize {
			sum.TooLarge++
			return nil
		}
		src, ok, err := readRegular(p, info, e.maxSize)
		if err != nil {
			return err
		}
		if !ok {
			sum.TooLarge++
			return nil
		}
		sum.Files++
		var (
			found  []finding.Finding
			capped int
		)
		if class == classDockerfile {
			found, capped, err = checkDockerfile(ctx, src, rel)
		} else {
			found, capped, err = checkWorkflow(ctx, src, rel)
		}
		if err != nil {
			return err
		}
		sum.Capped += capped
		for _, f := range found {
			if err := set.Add(f); err != nil {
				return errMerge
			}
		}
		return nil
	})
	if walkErr == nil && len(gl) > 0 {
		walkErr = e.scanGitLab(ctx, clean, gl, &sum, &set)
	}
	if walkErr != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, Summary{}, cerr
		}
		return nil, Summary{}, walkErr
	}
	// Nothing read while files of the kind were found is not a clean scan.
	switch {
	case sum.Files == 0 && sum.TooLarge+sum.NotRegular > 0:
		return nil, Summary{}, errSkipped
	case sum.Files == 0 && sum.Unsupported > 0:
		return nil, Summary{}, errUnsupported
	case sum.Files == 0:
		sum.NotFound = 1 // nothing to read: said in a count, not a bare ok
	}
	return set.List(), sum, nil
}

// readRegular reads the file at p, which the walk saw as info. It refuses
// a file that was swapped for another (a link, say) since the walk, and
// says false when the file grew past max.
func readRegular(p string, info fs.FileInfo, max int64) ([]byte, bool, error) {
	b, err := readFile(p, info, max+1)
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > max {
		return nil, false, nil
	}
	return b, true, nil
}

// readHead reads at most n leading bytes of the file at p.
func readHead(p string, info fs.FileInfo, n int64) ([]byte, error) {
	return readFile(p, info, n)
}

// readFile reads at most n bytes of the regular file at p, which must be
// the file the walk saw as info.
func readFile(p string, info fs.FileInfo, n int64) ([]byte, error) {
	// Look again right before the open, so a file swapped for a link or a
	// pipe since the walk is not opened; the check after the open catches
	// a swap in between.
	if again, err := os.Lstat(p); err != nil || !again.Mode().IsRegular() || !os.SameFile(info, again) {
		return nil, errRead
	}
	f, err := openfile.Open(p)
	if err != nil {
		return nil, errRead
	}
	return readHandle(f, info, n)
}

// readOpen is readRegular for a file that is open; it closes it.
func readOpen(f *os.File, info fs.FileInfo, max int64) ([]byte, bool, error) {
	b, err := readHandle(f, info, max+1)
	if err != nil || int64(len(b)) > max {
		return nil, false, err
	}
	return b, true, nil
}

// readHandle reads at most n bytes of f, which must be the file info is
// about, and closes it.
func readHandle(f *os.File, info fs.FileInfo, n int64) ([]byte, error) {
	defer f.Close()
	now, err := f.Stat()
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(info, now) {
		return nil, errRead
	}
	b, err := io.ReadAll(io.LimitReader(f, n))
	if err != nil {
		return nil, errRead
	}
	return b, nil
}
