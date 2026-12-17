package config

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sgnd/cops/internal/finding"
)

// The limits GitLab sets: files in one pipeline, levels of extends, and
// levels of !reference.
const (
	glMaxFiles   = 150
	glMaxExtends = 11
	glMaxRefs    = 10
)

// glMainFile is the file GitLab starts a pipeline from.
const glMainFile = ".gitlab-ci.yml"

// glScan reads the GitLab CI files of one scan. A file is read once and its
// own checks run once, however many pipelines include it.
type glScan struct {
	ctx     context.Context
	dir     string // the scan root
	root    *os.Root
	maxSize int64
	sum     *Summary
	set     *finding.Set
	files   map[string]*glFile  // by path under the scan root; nil when it cannot be read
	started map[string]bool     // files a pipeline was started from
	missing map[string]bool     // includes that were counted as not read
	trees   map[string][]string // the files of a repository, for patterns
}

// glFile is one parsed file.
type glFile struct {
	rel  string
	top  *ynode
	c    *collector
	vars map[string]string // the variables at its top that have a fixed value
	keys map[string]*ynode // the values at its top
}

// scanGitLab checks the GitLab CI files at rels and the files of the
// repository they include.
func (e *Engine) scanGitLab(ctx context.Context, dir string, rels []string, sum *Summary, set *finding.Set) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errRead
	}
	defer root.Close()
	g := &glScan{
		ctx: ctx, dir: dir, root: root, maxSize: e.maxSize, sum: sum, set: set,
		files: map[string]*glFile{}, started: map[string]bool{}, missing: map[string]bool{},
		trees: map[string][]string{},
	}
	// The files nearest to the root first: one of them may start the others
	// as child pipelines, and knows where the repository begins.
	slices.SortStableFunc(rels, func(a, b string) int { return strings.Count(a, "/") - strings.Count(b, "/") })
	for _, rel := range rels {
		if path.Base(rel) == glMainFile {
			err = g.pipeline(rel, g.repoOf(rel))
		} else {
			_, err = g.load(rel)
		}
		if err != nil {
			return err
		}
	}
	for _, rel := range slices.Sorted(maps.Keys(g.files)) {
		f := g.files[rel]
		if f == nil {
			continue
		}
		sum.Capped += f.c.capped
		for _, fd := range f.c.out {
			if err := set.Add(fd); err != nil {
				return errMerge
			}
		}
	}
	return nil
}

// repoOf is the folder of the repository that holds rel: the nearest one
// with a .git, else the scan root when a pipeline starts there, else the
// folder of rel itself.
func (g *glScan) repoOf(rel string) string {
	own := path.Dir(rel)
	for d := own; ; d = path.Dir(d) {
		if _, err := g.root.Lstat(filepath.FromSlash(path.Join(d, ".git"))); err == nil {
			return d
		}
		if d == "." {
			break
		}
	}
	if g.files[glMainFile] != nil {
		return "."
	}
	return own
}

// load reads the file at rel and runs the checks that need only that file.
// It returns nil when the file cannot be read; that is counted.
func (g *glScan) load(rel string) (*glFile, error) {
	if f, ok := g.files[rel]; ok {
		return f, nil
	}
	if err := g.ctx.Err(); err != nil {
		return nil, err
	}
	g.files[rel] = nil
	name := filepath.FromSlash(rel)
	info, err := g.root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		g.sum.Unsupported++
		return nil, nil
	case err != nil:
		return nil, errRead
	case !info.Mode().IsRegular():
		g.sum.NotRegular++
		return nil, nil
	}
	// The root refuses a path that a link leads out of it.
	h, err := g.root.Open(name)
	if err != nil {
		return nil, errRead
	}
	src, ok, err := readOpen(h, info, g.maxSize)
	if err != nil {
		return nil, err
	}
	if !ok {
		g.sum.TooLarge++
		return nil, nil
	}
	top, err := parseGitLab(src)
	if err != nil {
		return nil, err
	}
	g.sum.Files++
	f := &glFile{rel: rel, top: top, c: &collector{file: rel}, vars: glVars(top.get("variables")), keys: map[string]*ynode{}}
	for i, k := range top.keys {
		f.keys[k] = top.vals[i]
	}
	g.files[rel] = f
	return f, f.check(g.ctx)
}

// glInclude is one entry of an include.
type glInclude struct {
	local, remote, other string // one of them is set; other is a project or a component
	checked              bool   // a remote file with integrity
	line                 int
}

// glIncludes reads the value of include, or of trigger:include.
func glIncludes(n *ynode) ([]glInclude, error) {
	if n == nil {
		return nil, nil
	}
	var out []glInclude
	items := []*ynode{n}
	if n.kind == ySequence {
		items = n.items
	}
	if len(items) > glMaxFiles {
		return nil, errBudget
	}
	for _, it := range items {
		inc := glInclude{line: it.line}
		switch it.kind {
		case yScalar:
			if isWeb(it.value) {
				inc.remote = it.value
			} else {
				inc.local = it.value
			}
		case yMapping:
			inc.local, _ = it.get("local").str()
			inc.remote, _ = it.get("remote").str()
			inc.checked = it.get("integrity") != nil
			for _, k := range []string{"project", "component"} {
				if s, ok := it.get(k).str(); ok {
					inc.other = s
				}
			}
		default:
			return nil, errWorkflow
		}
		// The rest are templates, which come with GitLab, and files another
		// job makes.
		if inc.local != "" || inc.remote != "" || inc.other != "" {
			out = append(out, inc)
		}
	}
	return out, nil
}

func isWeb(s string) bool {
	l := strings.ToLower(s)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// locals are the files a local include names, under the scan root. A name
// with a variable, and a pattern that matches nothing, are counted as not
// read.
func (g *glScan) locals(repo, name string) ([]string, error) {
	name = strings.TrimPrefix(path.Clean("/"+name), "/")
	full := path.Join(repo, name)
	if !strings.ContainsAny(name, "*$") {
		return []string{full}, nil
	}
	var out []string
	if !strings.Contains(name, "$") {
		tree, err := g.tree(repo)
		if err != nil {
			return nil, err
		}
		re := globRe(name)
		for _, p := range tree {
			if re.MatchString(p) {
				out = append(out, path.Join(repo, p))
			}
		}
	}
	if len(out) == 0 && !g.missing[full] {
		g.missing[full] = true
		g.sum.Unsupported++
	}
	return out, nil
}

// tree lists the files of a repository once, by path in it.
func (g *glScan) tree(repo string) ([]string, error) {
	if t, ok := g.trees[repo]; ok {
		return t, nil
	}
	var out []string
	err := fs.WalkDir(g.root.FS(), repo, func(p string, d fs.DirEntry, err error) error {
		if cerr := g.ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			return errWalk
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return fs.SkipDir
			}
			return nil
		}
		if repo != "." {
			p = strings.TrimPrefix(p, repo+"/")
		}
		out = append(out, p)
		return nil
	})
	g.trees[repo] = out
	return out, err
}

// globRe is a pattern of include:local: * stays inside a folder, ** does
// not.
func globRe(pattern string) *regexp.Regexp {
	q := regexp.QuoteMeta(pattern)
	q = strings.ReplaceAll(q, `\*\*/`, `(?:.*/)?`)
	q = strings.ReplaceAll(q, `\*\*`, `.*`)
	q = strings.ReplaceAll(q, `\*`, `[^/]*`)
	return regexp.MustCompile(`^` + q + `$`)
}

// order returns the files of a pipeline, the one whose keys win first: a
// file before what it includes, and a later include before an earlier one.
func (g *glScan) order(rel, repo string) ([]*glFile, error) {
	var out []*glFile
	seen := map[string]bool{}
	var visit func(rel string) error
	visit = func(rel string) error {
		if seen[rel] {
			return nil
		}
		if len(seen) >= glMaxFiles {
			return errBudget
		}
		seen[rel] = true
		f, err := g.load(rel)
		if err != nil || f == nil {
			return err
		}
		out = append(out, f)
		incs, err := glIncludes(f.top.get("include"))
		if err != nil {
			return err
		}
		for i := len(incs) - 1; i >= 0; i-- {
			if incs[i].local == "" {
				continue
			}
			rels, err := g.locals(repo, incs[i].local)
			if err != nil {
				return err
			}
			for k := len(rels) - 1; k >= 0; k-- {
				if err := visit(rels[k]); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := visit(rel); err != nil {
		return nil, err
	}
	return out, nil
}

// pipeline checks the jobs of the pipeline that starts at rel, and those of
// its child pipelines.
func (g *glScan) pipeline(rel, repo string) error {
	todo := []string{rel}
	for len(todo) > 0 {
		rel, todo = todo[0], todo[1:]
		if g.started[rel] {
			continue
		}
		g.started[rel] = true
		files, err := g.order(rel, repo)
		if err != nil {
			return err
		}
		p := &glPipeline{files: files, memo: map[[2]string]glFound{}, limit: map[*ynode]bool{}}
		done := map[string]bool{}
		for _, f := range files {
			for i, name := range f.top.keys {
				if err := g.ctx.Err(); err != nil {
					return err
				}
				job := f.top.vals[i]
				if glReserved[name] || job.kind != yMapping {
					continue
				}
				incs, err := glIncludes(job.get("trigger").get("include"))
				if err != nil {
					return err
				}
				for _, inc := range incs {
					if inc.local == "" {
						continue
					}
					rels, err := g.locals(repo, inc.local)
					if err != nil {
						return err
					}
					todo = append(todo, rels...)
				}
				if strings.HasPrefix(name, ".") || done[name] {
					continue
				}
				done[name] = true
				if p.deploys(name) && p.anyBranch(name) {
					if err := f.c.add(ruleGLAnyBranch, f.top.klines[i], name, name); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// glReserved are the keys at the top of a file that are not jobs.
var glReserved = map[string]bool{
	"default": true, "include": true, "stages": true, "variables": true, "workflow": true,
	"image": true, "services": true, "cache": true, "before_script": true, "after_script": true,
	"spec": true, "types": true,
}

// glPipeline looks up what a job says once files and extends are put
// together.
type glPipeline struct {
	files []*glFile
	memo  map[[2]string]glFound
	limit map[*ynode]bool // the answers of limits and refsLimit
}

// glFound is the answer to a lookup. sure is false when part of the answer
// is in a place that was not read.
type glFound struct {
	n    *ynode
	sure bool
}

// find returns the value of key in job, from the job itself or from what it
// extends; the last one it extends wins.
func (p *glPipeline) find(job, key string, depth int) glFound {
	k := [2]string{job, key}
	if f, ok := p.memo[k]; ok {
		return f
	}
	p.memo[k] = glFound{} // what a job that extends itself gets
	f := p.look(job, key, depth)
	p.memo[k] = f
	return f
}

func (p *glPipeline) look(job, key string, depth int) glFound {
	var ext *ynode
	found := false
	for _, f := range p.files {
		def := f.keys[job]
		if def == nil {
			continue
		}
		found = true
		if v := def.get(key); v != nil {
			return glFound{v, true}
		}
		if ext == nil {
			ext = def.get("extends")
		}
	}
	if !found || depth >= glMaxExtends {
		return glFound{}
	}
	if ext == nil {
		return glFound{nil, true}
	}
	parents := []*ynode{ext}
	if ext.kind == ySequence {
		parents = ext.items
	}
	out := glFound{nil, true}
	for i := len(parents) - 1; i >= 0; i-- {
		name, ok := parents[i].str()
		if !ok {
			return glFound{}
		}
		f := p.find(name, key, depth+1)
		if f.n != nil {
			f.sure = f.sure && out.sure
			return f
		}
		out.sure = out.sure && f.sure
	}
	return out
}

// resolve follows !reference. It returns nil when the target is not known.
func (p *glPipeline) resolve(n *ynode) *ynode {
	for range glMaxRefs {
		if n == nil || n.kind != yReference {
			return n
		}
		if len(n.items) < 2 {
			return nil
		}
		job, ok1 := n.items[0].str()
		key, ok2 := n.items[1].str()
		if !ok1 || !ok2 {
			return nil
		}
		next := p.find(job, key, 0).n
		for _, it := range n.items[2:] {
			k, ok := it.str()
			if !ok {
				return nil
			}
			next = next.get(k)
		}
		n = next
	}
	return nil
}

// deployRe is a job or stage name that says deploy.
var deployRe = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:re)?deploy(?:ment)?(?:$|[^a-z])`)

// deploys says whether a job deploys: it starts an environment, or its name
// or stage says so.
func (p *glPipeline) deploys(job string) bool {
	if env := p.resolve(p.find(job, "environment", 0).n); env != nil {
		action, _ := env.get("action").str()
		return action == "" || action == "start"
	}
	stage, _ := p.resolve(p.find(job, "stage", 0).n).str()
	return deployRe.MatchString(job) || deployRe.MatchString(stage)
}

// anyBranch says whether nothing in the pipeline keeps job to some branch
// or tag. Where that cannot be told, it says false.
func (p *glPipeline) anyBranch(job string) bool {
	for _, f := range p.files {
		if r := f.top.get("workflow").get("rules"); r != nil {
			if p.limits(r) {
				return false
			}
			break
		}
	}
	for _, key := range []string{"rules", "only", "except"} {
		f := p.find(job, key, 0)
		if !f.sure {
			return false
		}
		switch {
		case f.n == nil:
		case key == "rules":
			return !p.limits(f.n)
		case p.refsLimit(f.n, key == "only"):
			return false
		}
	}
	return true
}

var (
	// branchRe is a condition on the branch or tag.
	branchRe = regexp.MustCompile(`CI_COMMIT_TAG|CI_COMMIT_REF_PROTECTED|` +
		`CI_(?:COMMIT_BRANCH|COMMIT_REF_NAME|COMMIT_REF_SLUG|DEFAULT_BRANCH|MERGE_REQUEST_TARGET_BRANCH_NAME)\}?["']?\s*(?:==|!=|=~|!~)|` +
		`(?:==|!=)\s*["']?\$\{?CI_(?:DEFAULT_BRANCH|COMMIT_BRANCH|COMMIT_REF_NAME)`)
	// ownVarRe is a variable GitLab does not set: what it holds is not known.
	ownVarRe = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)`)
)

// limits says whether a list of rules looks at the branch, or at something
// that is not known here.
func (p *glPipeline) limits(n *ynode) bool {
	rules := p.resolve(n)
	if rules == nil || rules.kind != ySequence {
		return true // not known
	}
	if v, ok := p.limit[rules]; ok {
		return v
	}
	p.limit[rules] = true // what rules that name themselves get
	p.limit[rules] = p.ruleLimits(rules)
	return p.limit[rules]
}

func (p *glPipeline) ruleLimits(rules *ynode) bool {
	for _, r := range rules.items {
		if r.kind == yReference || r.kind == ySequence {
			if p.limits(r) {
				return true
			}
			continue
		}
		cond := p.resolve(r.get("if"))
		if cond == nil {
			if r.get("if") != nil {
				return true
			}
			continue
		}
		if branchRe.MatchString(cond.value) {
			return true
		}
		for _, m := range ownVarRe.FindAllStringSubmatch(cond.value, -1) {
			if !strings.HasPrefix(m[1], "CI_") {
				return true
			}
		}
	}
	return false
}

// glAnyRef are the words of only and except that name no branch or tag.
var glAnyRef = map[string]bool{
	"api": true, "branches": true, "chat": true, "external": true, "external_pull_requests": true,
	"merge_requests": true, "pipelines": true, "pushes": true, "schedules": true, "triggers": true, "web": true,
}

// refsLimit says whether only or except keeps a job to some branch or tag.
func (p *glPipeline) refsLimit(n *ynode, only bool) bool {
	n = p.resolve(n)
	if n == nil {
		return true // not known
	}
	if n.kind == yMapping {
		if n.get("variables") != nil {
			return true // not known
		}
		refs := n.get("refs")
		if refs == nil {
			return false
		}
		if n = p.resolve(refs); n == nil {
			return true
		}
	}
	items := []*ynode{n}
	if n.kind == ySequence {
		items = n.items
	}
	for _, it := range items {
		s, ok := it.str()
		if !ok {
			return true
		}
		if only && !glAnyRef[s] || !only && s == "branches" {
			return true
		}
	}
	return false
}
