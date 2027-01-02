package config

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/openfile"
)

// The limits GitLab sets: files in one pipeline, levels of extends, and
// levels of !reference.
const (
	glMaxFiles   = 150
	glMaxExtends = 11
	glMaxRefs    = 10
)

// The limits of one scan. A parsed file takes many times its size in
// memory, and all of them are kept until the pipelines are put together.
const (
	glMaxBytes     = 4 << 20
	glMaxPipelines = 1000
	glMaxPattern   = 1024 // the length of an include with * in it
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
	bytes   int64               // read so far
	started map[string]bool     // the pipelines that were put together
	missing map[string]bool     // includes that were counted as not read
	trees   map[string][]string // the files of a repository, for patterns
}

// glFile is one parsed file.
type glFile struct {
	rel  string
	top  *ynode
	k    *glCheck // the checks that need only this file
	used bool     // it is part of a pipeline
	c    *collector
	vars map[string]string // the variables at its top that have a fixed value
	keys map[string]*ynode // the values at its top
}

// scanGitLab checks the GitLab CI files at rels and the files of the
// repository they include.
func (e *Engine) scanGitLab(ctx context.Context, dir string, rels []string, sum *Summary, set *finding.Set) error {
	root, err := openfile.Root(dir)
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
			err = g.pipelines(rel, g.repoOf(rel))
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
		if !f.used {
			if err := g.alone(f); err != nil {
				return err
			}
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
	case err != nil, !info.Mode().IsRegular():
		g.sum.NotRegular++
		return nil, nil
	}
	// The root refuses a path that a link leads out of it.
	h, err := openfile.In(g.root, name)
	if err != nil {
		g.sum.NotRegular++
		return nil, nil
	}
	src, ok, err := readOpen(h, info, min(g.maxSize, glMaxBytes-g.bytes))
	if err != nil {
		return nil, err
	}
	if !ok {
		g.sum.TooLarge++
		return nil, nil
	}
	g.bytes += int64(len(src))
	top, err := parseGitLab(src)
	if err != nil {
		// The other files are still worth reading; the count fails the gate.
		g.sum.Unsupported++
		return nil, nil
	}
	g.sum.Files++
	f := &glFile{rel: rel, top: top, c: &collector{file: rel}, vars: glVars(top.get("variables")), keys: map[string]*ynode{}}
	for i, k := range top.keys {
		f.keys[k] = top.vals[i]
	}
	f.k = &glCheck{f, g.ctx, map[*ynode]bool{}}
	g.files[rel] = f
	return f, f.k.file()
}

// glInclude is one entry of an include.
type glInclude struct {
	local  string // a file of the repository
	remote string // a web address without integrity
	other  string // anything else that is not read, for the title
	line   int
}

// glIncludes reads the value of include, or of trigger:include. Templates
// come with GitLab and are left out; every other entry is returned.
func glIncludes(n *ynode) []glInclude {
	if n == nil {
		return nil
	}
	items := []*ynode{n}
	if n.kind == ySequence {
		items = n.items
	}
	if len(items) > glMaxFiles {
		return []glInclude{{other: "more files than GitLab takes", line: n.line}}
	}
	var out []glInclude
	for _, it := range items {
		inc := glInclude{line: it.line}
		local, isLocal := it.get("local").str()
		remote, isRemote := it.get("remote").str()
		project, isProject := it.get("project").str()
		component, isComponent := it.get("component").str()
		_, isTemplate := it.get("template").str()
		text, isText := it.str()
		switch {
		case isText && isWeb(text):
			inc.remote = text
		case isText:
			inc.local = text
		case isLocal:
			inc.local = local
		case isRemote && it.get("integrity") == nil:
			inc.remote = remote
		case isRemote:
			inc.other = "a web address"
		case isProject:
			inc.other = project
		case isComponent:
			inc.other = component
		case isTemplate:
			continue
		case it.get("artifact") != nil:
			inc.other = "a file another job makes"
		default:
			inc.other = "an entry cops does not know"
		}
		out = append(out, inc)
	}
	return out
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
	if !strings.Contains(name, "$") && len(name) <= glMaxPattern {
		tree, err := g.tree(repo)
		if err != nil {
			return nil, err
		}
		re := globRe(name)
		for _, p := range tree {
			if err := g.ctx.Err(); err != nil {
				return nil, err
			}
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

var starsRe = regexp.MustCompile(`\*{3,}`)

// globRe is a pattern of include:local: * stays inside a folder, ** does
// not.
func globRe(pattern string) *regexp.Regexp {
	q := regexp.QuoteMeta(starsRe.ReplaceAllString(pattern, "**"))
	q = strings.ReplaceAll(q, `\*\*/`, `(?:.*/)?`)
	q = strings.ReplaceAll(q, `\*\*`, `.*`)
	q = strings.ReplaceAll(q, `\*`, `[^/]*`)
	return regexp.MustCompile(`^` + q + `$`)
}

// order returns the files of a pipeline that starts at rels, the one whose
// keys win first: a file before what it includes, and a later file before an
// earlier one.
func (g *glScan) order(rels []string, repo string) ([]*glFile, error) {
	var out []*glFile
	seen := map[string]bool{}
	full := false
	var visit func(rels []string) error
	visit = func(rels []string) error {
		for i := len(rels) - 1; i >= 0; i-- {
			if seen[rels[i]] || full {
				continue
			}
			if len(seen) >= glMaxFiles {
				full = true
				g.sum.Unsupported++
				continue
			}
			seen[rels[i]] = true
			f, err := g.load(rels[i])
			if err != nil {
				return err
			}
			if f == nil {
				continue
			}
			f.used = true
			out = append(out, f)
			in, err := g.localFiles(glIncludes(f.top.get("include")), repo)
			if err != nil {
				return err
			}
			if err := visit(in); err != nil {
				return err
			}
		}
		return nil
	}
	err := visit(rels)
	return out, err
}

// localFiles are the files that the local ones of incs name, in order.
func (g *glScan) localFiles(incs []glInclude, repo string) ([]string, error) {
	var out []string
	for _, inc := range incs {
		if inc.local == "" {
			continue
		}
		rels, err := g.locals(repo, inc.local)
		if err != nil {
			return nil, err
		}
		out = append(out, rels...)
	}
	return out, nil
}

// pipelines checks the pipeline that starts at rel, and its child pipelines.
func (g *glScan) pipelines(rel, repo string) error {
	if g.started[rel] {
		return nil // it was a child of one before
	}
	g.started[rel] = true
	rels := []string{rel}
	starts := [2]bool{true, true}
	child := false
	var todo []glChild
	for first := true; first || len(todo) > 0; first = false {
		if !first {
			var err error
			if rels, err = g.localFiles(todo[0].incs, repo); err != nil {
				return err
			}
			starts, child = todo[0].starts, true
			todo = todo[1:]
		}
		files, err := g.order(rels, repo)
		if err != nil {
			return err
		}
		p := newPipeline(files)
		p.child, p.starts = child, starts
		done := map[string]bool{}
		jobs, unread := 0, false
		for _, f := range files {
			for _, inc := range glIncludes(f.top.get("include")) {
				unread = unread || inc.local == ""
			}
			if err := p.references(f, f.top); err != nil {
				return err
			}
			for i, name := range f.top.keys {
				if err := g.ctx.Err(); err != nil {
					return err
				}
				job := f.top.vals[i]
				if name != "default" && glReserved[name] || job.kind != yMapping {
					continue
				}
				if err := p.references(f, job); err != nil {
					return err
				}
				if incs := glIncludes(job.get("trigger").get("include")); len(incs) > 0 {
					var names []string
					read := false
					for _, inc := range incs {
						read = read || inc.local != ""
						names = append(names, strings.TrimPrefix(path.Clean("/"+inc.local), "/"))
					}
					key := repo + "\x00" + strings.Join(names, "\x00")
					if len(names) == 1 {
						key = path.Join(repo, names[0])
					}
					// A hidden job starts nothing itself; what extends it is not
					// followed, so its child counts as started for anyone.
					at := glChild{incs, [2]bool{true, true}}
					if !strings.HasPrefix(name, ".") {
						at.starts = [2]bool{p.started(name, p.event(false)), p.started(name, p.event(true))}
					}
					again := fmt.Sprint(key, "\x00", at.starts)
					switch {
					case !read:
						g.sum.Unsupported++ // the whole child is elsewhere
					case g.started[again]:
					case len(g.started) >= 2*glMaxPipelines:
						g.sum.Unsupported++
					default:
						// The file is no pipeline of its own any more.
						g.started[key], g.started[again] = true, true
						todo = append(todo, at)
					}
				}
				if name == "default" || strings.HasPrefix(name, ".") || done[name] {
					continue
				}
				jobs++
				done[name] = true
				if p.deploys(name) && p.anyBranch(name) {
					if err := f.c.add(ruleGLAnyBranch, f.top.klines[i], name, name); err != nil {
						return err
					}
				}
			}
		}
		if jobs == 0 && unread {
			g.sum.Unsupported++ // the whole pipeline is elsewhere
		}
	}
	return nil
}

// glChild is a child pipeline: its files, and whether the job that starts it
// may run for each event.
type glChild struct {
	incs   []glInclude
	starts [2]bool // for a branch, for a merge request
}

// alone follows the !reference nodes of a file no pipeline includes.
func (g *glScan) alone(f *glFile) error {
	p := newPipeline([]*glFile{f})
	if err := p.references(f, f.top); err != nil {
		return err
	}
	for i, name := range f.top.keys {
		if name != "default" && glReserved[name] {
			continue
		}
		if err := p.references(f, f.top.vals[i]); err != nil {
			return err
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
	memo  map[glKey]glFound
	when  map[glWhen]outcome
	refs  map[*ynode]bool // the !reference nodes that were followed

	child  bool    // another pipeline starts it
	starts [2]bool // the events it may start for, as in glChild
}

func newPipeline(files []*glFile) *glPipeline {
	return &glPipeline{
		files: files, memo: map[glKey]glFound{}, when: map[glWhen]outcome{}, refs: map[*ynode]bool{},
		starts: [2]bool{true, true},
	}
}

// glKey is a key of a job, or a key in the mapping that key holds.
type glKey struct{ job, key, sub string }

// glFound is the answer to a lookup, and the file it stands in. sure is
// false when part of the answer is in a place that was not read. whole is
// true when sub was asked for and key holds no mapping.
type glFound struct {
	n     *ynode
	f     *glFile
	sure  bool
	whole bool
}

// find returns the value of k in a job, from the job itself or from what it
// extends; the last one it extends wins.
func (p *glPipeline) find(k glKey, depth int) glFound {
	if f, ok := p.memo[k]; ok {
		return f
	}
	f := p.look(k, depth)
	p.memo[k] = f
	return f
}

func (p *glPipeline) look(k glKey, depth int) glFound {
	var ext *ynode
	found := false
	for _, f := range p.files {
		def := f.keys[k.job]
		if def == nil {
			continue
		}
		found = true
		if v := def.get(k.key); v != nil {
			if k.sub == "" || v.kind != yMapping {
				return glFound{v, f, true, k.sub != ""}
			}
			if v = v.get(k.sub); v != nil {
				return glFound{v, f, true, false}
			}
		}
		if ext == nil {
			ext = def.get("extends")
		}
	}
	if !found || depth >= glMaxExtends {
		return glFound{}
	}
	out := glFound{sure: true}
	if ext == nil {
		return out
	}
	parents := []*ynode{ext}
	if ext.kind == ySequence {
		parents = ext.items
	}
	for i := len(parents) - 1; i >= 0; i-- {
		name, ok := parents[i].str()
		if !ok {
			return glFound{}
		}
		f := p.find(glKey{name, k.key, k.sub}, depth+1)
		if f.n != nil {
			f.sure = f.sure && out.sure
			return f
		}
		out.sure = out.sure && f.sure
	}
	return out
}

// sub returns the value of k.sub in a mapping that is put together from all
// a job extends. whole is the value of k.key when that is no mapping.
func (p *glPipeline) sub(k glKey) (n, whole *ynode) {
	v := p.resolve(p.find(glKey{k.job, k.key, ""}, 0)).n
	if v == nil {
		return nil, nil
	}
	if v.kind != yMapping {
		return nil, v
	}
	if w := v.get(k.sub); w != nil {
		return w, nil
	}
	if f := p.find(k, 0); !f.whole {
		return f.n, nil
	}
	return nil, nil
}

// resolve follows !reference. It returns no node when the target is not
// known.
func (p *glPipeline) resolve(at glFound) glFound {
	for range glMaxRefs {
		n := at.n
		if n == nil || n.kind != yReference {
			return at
		}
		if len(n.items) < 2 {
			return glFound{}
		}
		job, ok1 := n.items[0].str()
		key, ok2 := n.items[1].str()
		if !ok1 || !ok2 {
			return glFound{}
		}
		at = p.find(glKey{job, key, ""}, 0)
		for _, it := range n.items[2:] {
			k, ok := it.str()
			if !ok {
				return glFound{}
			}
			at.n = at.n.get(k)
		}
	}
	return glFound{}
}

// references checks what the !reference nodes in a job point at, as the key
// they stand in. A target under a key GitLab knows is checked already; one
// under a key of their own is only known to be a script from here.
func (p *glPipeline) references(f *glFile, job *ynode) error {
	for _, key := range glChecked {
		if err := p.follow(job.get(key), key, 0); err != nil {
			return err
		}
	}
	return nil
}

func (p *glPipeline) follow(n *ynode, key string, depth int) error {
	if n == nil || depth > 2*glMaxRefs {
		return nil
	}
	switch n.kind {
	case ySequence:
		for _, it := range n.items {
			if err := p.follow(it, key, depth+1); err != nil {
				return err
			}
		}
	case yReference:
		if p.refs[n] {
			return nil
		}
		p.refs[n] = true
		at := p.resolve(glFound{n: n})
		if at.n == nil {
			return nil
		}
		if err := at.f.k.key(key, at.n, "\x00reference"); err != nil {
			return err
		}
		return p.follow(at.n, key, depth+1)
	case yMapping:
		switch key {
		case "rules":
			return p.follow(n.get("variables"), "variables", depth+1)
		case "variables":
			for i, v := range n.vals {
				if v.kind != yReference {
					continue
				}
				if at := p.resolve(glFound{n: v}); at.n != nil {
					if err := at.f.k.variable(n.keys[i], at.n); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// deployRe is a job or stage name that says deploy.
var deployRe = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:re)?deploy(?:ment)?(?:$|[^a-z])`)

// reviewRe is an environment made for one branch or merge request. Anyone
// who can push is meant to deploy there.
var reviewRe = regexp.MustCompile(`(?i)^review\b|CI_COMMIT_REF_(?:SLUG|NAME)|CI_COMMIT_BRANCH|CI_MERGE_REQUEST_`)

// prodRe is an environment that is there for everybody, whatever else is in
// its name.
var prodRe = regexp.MustCompile(`(?i)(?:\b|_)(?:prod|production|live|staging)(?:\b|_)`)

// deploys says whether a job deploys: it starts an environment, or its name
// or stage says so.
func (p *glPipeline) deploys(job string) bool {
	if p.find(glKey{job, "environment", ""}, 0).n != nil {
		name, whole := p.sub(glKey{job, "environment", "name"})
		if whole != nil {
			name = whole
		}
		if text, _ := name.str(); reviewRe.MatchString(text) && !prodRe.MatchString(text) {
			return false
		}
		action, _ := p.sub(glKey{job, "environment", "action"})
		a, _ := action.str()
		return a == "" || a == "start"
	}
	stage, _ := p.resolve(p.find(glKey{job, "stage", ""}, 0)).n.str()
	return deployRe.MatchString(job) || deployRe.MatchString(stage)
}
