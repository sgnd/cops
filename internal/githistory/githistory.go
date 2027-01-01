// Package githistory reads every version of every file in the history of a
// git repository. It reads the .git folder itself: it starts no program, so
// no setting or hook of the repository runs, and it writes nothing.
//
// Read are loose objects and pack files (index version 2) with SHA-1 names.
// The history is every commit that a branch, a remote branch, a tag, the
// stash, or the HEAD or a ref of any worktree reaches. A repository with
// SHA-256 names, or with refs kept in another form or folder, is refused.
//
// Not read, so a secret there is not seen: commits that only the reflog or a
// file such as ORIG_HEAD still knows, the text of commits and tags,
// submodules, and what a link points at (its own text is read).
//
// The repository may be hostile. Everything is opened under the .git folder
// and no link leads out of it; a list of other object folders (alternates)
// is not followed, and neither are commondir in a .git folder and grafts:
// such a repository is refused. A .git file is followed only to a worktree
// that points back at it and that its repository lists. Every object is
// checked against its name. Sizes, depths, the number of entries and what is
// held at once are bounded, and ctx is looked at for every object.
package githistory

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"hash/maphash"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sgnd/cops/internal/openfile"
)

// The limits. A repository past one of them fails; its history is never
// taken as read.
const (
	maxObject = 64 << 20 // bytes of an object that is read whole
	maxDepth  = 256      // folders inside folders
	maxSmall  = 64 << 20 // bytes of packed-refs and the like
	maxPath   = 4096     // bytes of a path
)

// maxEntries bounds the files and folders, each counted once per version and
// path, and the commits. A test sets it lower.
var maxEntries = 10_000_000

// maxHeld bounds the bytes of the folders that are open at once, one in the
// other. A test sets it lower.
var maxHeld = 128 << 20

// The errors are fixed text: no path, no content.
var (
	ErrNone     = errors.New("git history: the folder has no .git")
	ErrFormat   = errors.New("git history: the repository uses a format that is not read yet")
	ErrPlace    = errors.New("git history: .git does not lead to a worktree of this folder; a submodule and a separate git folder are not read yet")
	ErrDamaged  = errors.New("git history: the repository is damaged")
	ErrTooLarge = errors.New("git history: the repository is larger than cops reads")

	errMissing = errors.New("git history: an object is missing")
)

type hash [20]byte

// TaggedFile is the path given to a file that a tag names by itself.
const TaggedFile = "file-without-a-path"

// Version is one version of a file, given once for each path it had.
type Version struct {
	Path   string // relative to the top of the repository, with forward slashes
	Commit string // the first commit that has it; the object itself when only a tag names it

	ctx  context.Context // of the Each that gave it
	repo *Repo
	id   hash
}

// Stats say what was read and what could not be.
type Stats struct {
	Commits    int
	Missing    int // objects that are not here, as in a shallow or partial clone
	Submodules int // not read
}

// Repo is an open repository.
type Repo struct {
	common *os.Root // the .git folder with the objects
	own    *os.Root // the folder with HEAD; another one in a worktree
	packs  []*pack
	opened bool // the packs are
	cache  cache
	probe  func(hash) // nil in production; set by a test to count object reads
}

// Open opens the repository whose top folder is root.
func Open(root string) (*Repo, error) {
	dotgit := filepath.Join(root, ".git")
	info, err := os.Lstat(dotgit)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ErrNone
	case err != nil:
		return nil, ErrPlace
	}
	r := &Repo{}
	switch {
	case info.IsDir():
		if r.common, err = openfile.Root(dotgit); err != nil {
			return nil, ErrPlace
		}
		r.own = r.common
	case info.Mode().IsRegular():
		if err := r.openWorktree(dotgit, info); err != nil {
			r.Close()
			return nil, err
		}
	default:
		return nil, ErrPlace
	}
	// Each of these gives a repository another history than its own refs and
	// objects say; git follows them.
	for _, name := range []string{"reftable", "commondir", filepath.Join("info", "grafts")} {
		if _, err := r.common.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			r.Close()
			return nil, ErrFormat
		}
	}
	for _, o := range []*os.Root{r.own, r.common} {
		if _, err := readHead(o); err != nil {
			r.Close()
			return nil, err
		}
		// A setting can keep the refs in another form or folder. Git writes
		// none for refs in files, so the name alone is enough to refuse.
		for _, name := range []string{"config", "config.worktree"} {
			b, err := small(o, name)
			if err == nil && bytes.Contains(bytes.ToLower(b), []byte("refstorage")) {
				err = ErrFormat
			}
			if err != nil {
				r.Close()
				return nil, err
			}
		}
	}
	return r, nil
}

// readHead is what HEAD holds: the name of an object or "ref: refs/...".
func readHead(o *os.Root) (string, error) {
	b, err := small(o, "HEAD")
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if name, ok := strings.CutPrefix(s, "ref:"); ok {
		if name = strings.TrimSpace(name); !strings.HasPrefix(name, "refs/") {
			return "", ErrDamaged
		}
		return "ref: " + name, nil
	}
	_, err = parseHash(s)
	return s, err
}

// openWorktree follows the .git file of a worktree to its own folder and the
// one it shares. A repository can write any path in that file, so the folder
// must name this .git file back, as git writes it, and be one of the
// worktrees of the repository it shares.
func (r *Repo) openWorktree(dotgit string, info fs.FileInfo) error {
	if info.Size() > 4096 {
		return ErrPlace
	}
	f, now, err := openfile.Regular(dotgit)
	if err != nil {
		return ErrPlace
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 || !os.SameFile(info, now) {
		return ErrPlace
	}
	line, ok := strings.CutPrefix(string(b), "gitdir: ")
	if !ok {
		return ErrPlace
	}
	own, err := resolve(filepath.Dir(dotgit), line)
	if err != nil {
		return err
	}
	if r.own, err = openfile.Root(own); err != nil {
		return ErrPlace
	}
	var paths [2]string
	for i, name := range []string{"gitdir", "commondir"} {
		b, err := small(r.own, name)
		if err != nil || len(b) == 0 || len(b) > 4096 {
			return ErrPlace
		}
		if paths[i], err = resolve(own, string(b)); err != nil {
			return err
		}
	}
	if there, err := os.Lstat(paths[0]); err != nil || !os.SameFile(info, there) {
		return ErrPlace
	}
	if r.common, err = openfile.Root(paths[1]); err != nil {
		return ErrPlace
	}
	// A path can lead through links, so the folders that were opened are
	// compared, not their names.
	mine, err1 := r.own.Stat(".")
	listed, err2 := r.common.Stat(filepath.Join("worktrees", filepath.Base(own)))
	if err1 != nil || err2 != nil || !os.SameFile(mine, listed) {
		return ErrPlace
	}
	return nil
}

// resolve is a path that a .git file or a worktree holds, seen from dir. A path to another machine,
// which Windows opens over the network, is refused before it is touched.
func resolve(dir, p string) (string, error) {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(strings.ReplaceAll(p, `\`, "/"), "//") {
		return "", ErrPlace
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return p, nil
}

// Close closes the files.
func (r *Repo) Close() {
	for _, p := range r.packs {
		p.f.Close()
	}
	for _, o := range []*os.Root{r.common, r.own} {
		if o != nil {
			_ = o.Close() // without a worktree it is one folder, closed twice
		}
	}
}

// small reads a small file under o; a missing one is nil.
func small(o *os.Root, name string) ([]byte, error) {
	info, err := o.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrDamaged
	}
	if info.Size() > maxSmall {
		return nil, ErrTooLarge
	}
	f, _, err := openfile.RegularIn(o, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrDamaged
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSmall+1))
	if err != nil {
		return nil, ErrDamaged
	}
	if len(b) > maxSmall {
		return nil, ErrTooLarge
	}
	return b, nil
}

// parseHash reads a name in hex. A SHA-256 name is ErrFormat.
func parseHash(s string) (hash, error) {
	var h hash
	if len(s) == 64 {
		return h, ErrFormat
	}
	if len(s) != 40 {
		return h, ErrDamaged
	}
	if _, err := hex.Decode(h[:], []byte(s)); err != nil {
		return h, ErrDamaged
	}
	return h, nil
}

// tips are the objects the refs name: HEAD first, then the rest by the name
// of the ref.
func (r *Repo) tips(ctx context.Context, st *Stats) ([]hash, error) {
	refs := map[string]string{}
	packed, err := small(r.common, "packed-refs")
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(packed)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '^' {
			continue
		}
		id, name, ok := strings.Cut(line, " ")
		if !ok {
			return nil, ErrDamaged
		}
		if refs[name] != "" {
			return nil, ErrDamaged // git may take either
		}
		refs[name] = id
	}
	if err := readRefs(ctx, r.common, "refs", refs); err != nil {
		return nil, err
	}
	// A worktree, the main one too, may stand on a commit no branch has, and
	// has a few refs of its own.
	var ids []string
	for _, o := range []*os.Root{r.own, r.common} {
		id, err := readHead(o)
		if err != nil {
			return nil, err
		}
		if name, ok := strings.CutPrefix(id, "ref: "); ok && refs[name] != "" {
			id = refs[name]
		}
		ids = append(ids, id)
	}
	trees, err := fs.ReadDir(r.common.FS(), "worktrees")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, ErrDamaged
	}
	for _, d := range trees {
		if d.Type().IsRegular() {
			continue // a system may leave a file there
		}
		if !d.IsDir() {
			return nil, ErrDamaged
		}
		dir := "worktrees/" + d.Name()
		b, err := small(r.common, filepath.FromSlash(dir+"/HEAD"))
		if err != nil {
			return nil, err
		}
		refs[dir+"/HEAD"] = strings.TrimSpace(string(b))
		if err := readRefs(ctx, r.common, dir+"/refs", refs); err != nil {
			return nil, err
		}
	}
	for _, n := range slices.Sorted(maps.Keys(refs)) {
		ids = append(ids, refs[n])
	}
	// The stash keeps its older entries in its log.
	log, err := small(r.common, filepath.Join("logs", "refs", "stash"))
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(log)) {
		if f := strings.SplitN(line, " ", 3); len(f) == 3 {
			ids = append(ids, f[1])
		}
	}
	var out []hash
	for _, id := range ids {
		if id == "" {
			st.Missing++ // a crash can leave an empty ref: what it named is lost
			continue
		}
		if name, ok := strings.CutPrefix(id, "ref:"); ok {
			// Another ref, which is in the list too when it is there.
			if name = strings.TrimSpace(name); !strings.HasPrefix(name, "refs/") || strings.Contains(name, "..") {
				return nil, ErrDamaged
			}
			continue
		}
		h, err := parseHash(id)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

// readRefs adds the refs in files under dir to refs.
func readRefs(ctx context.Context, o *os.Root, dir string, refs map[string]string) error {
	return fs.WalkDir(o.FS(), dir, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return ErrDamaged
		}
		// Git gives no ref such a name; a system may leave such a file.
		if d.IsDir() || strings.HasSuffix(p, ".lock") || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		b, err := small(o, filepath.FromSlash(p))
		if err != nil {
			return err
		}
		refs[p] = strings.TrimSpace(string(b))
		return nil
	})
}

type commit struct {
	id, tree hash
	file     bool // a tag names a file by itself: id, with no tree
}

// commits lists the commits the tips reach, parents before children, and
// the trees and files a tag names by itself.
func (r *Repo) commits(ctx context.Context, st *Stats) (list []commit, err error) {
	tips, err := r.tips(ctx, st)
	if err != nil {
		return nil, err
	}
	if err := r.openPacks(ctx); err != nil {
		return nil, err
	}
	shallow := map[hash]bool{}
	b, err := small(r.common, "shallow")
	if err != nil {
		return nil, err
	}
	for _, s := range strings.Fields(string(b)) {
		h, err := parseHash(s)
		if err != nil {
			return nil, err
		}
		shallow[h] = true
	}
	type step struct {
		id   hash
		done *commit // set when the parents are in the list
	}
	seen := map[hash]bool{}
	var stack []step
	for _, t := range slices.Backward(tips) {
		stack = append(stack, step{id: t})
	}
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(stack) > maxEntries {
			return nil, ErrTooLarge
		}
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if s.done != nil {
			list = append(list, *s.done)
			continue
		}
		if seen[s.id] {
			continue
		}
		seen[s.id] = true
		if len(seen) > maxEntries {
			return nil, ErrTooLarge
		}
		kind, data, err := r.object(ctx, s.id)
		if errors.Is(err, errMissing) {
			st.Missing++
			continue
		}
		if err != nil {
			return nil, err
		}
		switch kind {
		case kindTag:
			h, err := parseHash(field(data, "object"))
			if err != nil {
				return nil, err
			}
			stack = append(stack, step{id: h})
		case kindTree:
			list = append(list, commit{id: s.id, tree: s.id}) // a tag on a tree
		case kindBlob:
			list = append(list, commit{id: s.id, file: true})
		case kindCommit:
			c := &commit{id: s.id}
			if c.tree, err = parseHash(field(data, "tree")); err != nil {
				return nil, err
			}
			stack = append(stack, step{done: c})
			if shallow[s.id] {
				if field(data, "parent") != "" {
					st.Missing++
				}
				continue
			}
			for _, p := range slices.Backward(parents(data)) {
				h, err := parseHash(p)
				if err != nil {
					return nil, err
				}
				stack = append(stack, step{id: h})
			}
		}
	}
	return list, nil
}

// field is the value of the first header called name.
func field(data []byte, name string) string {
	head, _, _ := bytes.Cut(data, []byte("\n\n"))
	for line := range bytes.Lines(head) {
		if v, ok := bytes.CutPrefix(line, []byte(name+" ")); ok {
			return string(bytes.TrimSpace(v))
		}
	}
	return ""
}

func parents(data []byte) []string {
	var out []string
	head, _, _ := bytes.Cut(data, []byte("\n\n"))
	for line := range bytes.Lines(head) {
		if v, ok := bytes.CutPrefix(line, []byte("parent ")); ok {
			out = append(out, string(bytes.TrimSpace(v)))
		}
	}
	return out
}

// entry is an object at a path, and what it was read as: an object that is
// named as one thing once is still read when it is named as another. The path is kept as a hash: it only has to
// tell paths apart for one object, and a history has many.
type entry struct {
	id   hash
	path uint64
	as   int // kindTree, kindBlob, or kindCommit for a submodule
}

type walk struct {
	ctx  context.Context
	repo *Repo
	seed maphash.Seed
	seen map[entry]bool
	st   *Stats
	pass Pass
	fn   func(Version) error
	held int // bytes of the folders from the top to the one that is read
}

// Pass says whether a folder of a commit is not read: dir is its path,
// relative to the top of the repository with forward slashes, and beside
// says whether the folder that holds it has a regular file of that name in
// the same commit.
type Pass func(dir string, beside func(name string) bool) bool

// Each calls fn for every version of every file, older commits first. A
// version that stays at its path through many commits is given once. A
// folder pass says yes to is not read at that commit, but is read at
// another commit where pass says no to it; pass may be nil.
func (r *Repo) Each(ctx context.Context, pass Pass, fn func(Version) error) (Stats, error) {
	var st Stats
	list, err := r.commits(ctx, &st)
	if err != nil {
		return st, err
	}
	w := &walk{ctx: ctx, repo: r, seed: maphash.MakeSeed(), seen: map[entry]bool{}, st: &st, pass: pass, fn: fn}
	for _, c := range list {
		if c.file {
			if err := w.file(entry{id: c.id, as: kindBlob}, TaggedFile, hex.EncodeToString(c.id[:])); err != nil {
				return st, err
			}
			continue
		}
		if c.tree != c.id { // else it is a folder that a tag names
			st.Commits++
		}
		if err := w.tree(entry{id: c.tree, as: kindTree}, "", hex.EncodeToString(c.id[:]), 0); err != nil {
			return st, err
		}
	}
	return st, nil
}

// first says whether e was not seen before.
func (w *walk) first(e entry) (bool, error) {
	if w.seen[e] {
		return false, nil
	}
	if len(w.seen) >= maxEntries {
		return false, ErrTooLarge
	}
	w.seen[e] = true
	return true, nil
}

func (w *walk) tree(e entry, dir, commit string, depth int) error {
	if ok, err := w.first(e); !ok {
		return err
	}
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if depth > maxDepth {
		return ErrTooLarge
	}
	kind, data, err := w.repo.object(w.ctx, e.id)
	if errors.Is(err, errMissing) {
		w.st.Missing++
		return nil
	}
	if err != nil {
		return err
	}
	if kind != kindTree {
		return ErrDamaged
	}
	if w.held += len(data); w.held > maxHeld {
		return ErrTooLarge
	}
	defer func(n int) { w.held -= n }(len(data))
	beside := regularFiles(data)
	for len(data) > 0 {
		if err := w.ctx.Err(); err != nil {
			return err
		}
		mode, rest, ok1 := bytes.Cut(data, []byte(" "))
		name, rest, ok2 := bytes.Cut(rest, []byte{0})
		if !ok1 || !ok2 || len(rest) < len(hash{}) || !goodName(name) {
			return ErrDamaged
		}
		if len(dir)+len(name) > maxPath {
			return ErrTooLarge
		}
		child := entry{id: hash(rest[:20]), path: w.pathHash(e.path, name)}
		data = rest[20:]
		switch string(mode) {
		case "40000", "040000":
			// Asked before the folder is marked seen, so the same folder
			// is read at a commit where pass says no.
			if w.pass != nil && w.pass(dir+string(name), beside) {
				continue
			}
			child.as = kindTree
			if err := w.tree(child, dir+string(name)+"/", commit, depth+1); err != nil {
				return err
			}
		case "160000":
			// A submodule: a commit of another repository, so it is not
			// here. A file under this mode is a file all the same.
			child.as = kindCommit
			ok, err := w.first(child)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			kind, _, _, err := w.repo.read(w.ctx, child.id, 0, 0)
			if kind != kindBlob && !errors.Is(err, ErrTooLarge) {
				if err != nil && !errors.Is(err, errMissing) {
					return err
				}
				w.st.Submodules++
				continue
			}
			fallthrough
		default: // files, and links, whose text is where they point
			child.as = kindBlob
			if err := w.file(child, dir+string(name), commit); err != nil {
				return err
			}
		}
	}
	return nil
}

// regularFiles says, for the entries of a folder, whether one is a regular
// file of that name. It reads the entries the first time it is asked; an
// entry it cannot read ends the list, and the walk fails on it anyway.
func regularFiles(data []byte) func(name string) bool {
	var files map[string]bool
	return func(name string) bool {
		if files == nil {
			files = map[string]bool{}
			for rest := data; len(rest) > 0; {
				mode, after, ok1 := bytes.Cut(rest, []byte(" "))
				n, after, ok2 := bytes.Cut(after, []byte{0})
				if !ok1 || !ok2 || len(after) < len(hash{}) {
					break
				}
				if bytes.HasPrefix(mode, []byte("100")) {
					files[string(n)] = true
				}
				rest = after[len(hash{}):]
			}
		}
		return files[name]
	}
}

func (w *walk) file(e entry, path, commit string) error {
	if ok, err := w.first(e); !ok {
		return err
	}
	if err := w.ctx.Err(); err != nil {
		return err
	}
	err := w.fn(Version{Path: path, Commit: commit, ctx: w.ctx, repo: w.repo, id: e.id})
	if errors.Is(err, errMissing) {
		w.st.Missing++
		return nil
	}
	return err
}

func (w *walk) pathHash(dir uint64, name []byte) uint64 {
	var h maphash.Hash
	h.SetSeed(w.seed)
	maphash.WriteComparable(&h, dir)
	h.Write(name)
	return h.Sum64()
}

func goodName(b []byte) bool {
	s := string(b)
	return s != "" && s != "." && s != ".." && !strings.Contains(s, "/")
}

// Read returns the content of the file when it is at most max bytes. When it
// is larger, or cannot be built within the limits, it returns false and the first bytes, at most head, or none when
// they cannot be had within the limits. The content may be shared:
// do not change it. An error must be handed back to Each.
func (v Version) Read(max int64, head int) ([]byte, bool, error) {
	max = min(max, maxObject)
	kind, size, data, err := v.repo.read(v.ctx, v.id, max, head)
	if errors.Is(err, ErrTooLarge) {
		return nil, false, nil // it, or what it is built from
	}
	if err != nil {
		return nil, false, err
	}
	if kind != kindBlob {
		return nil, false, ErrDamaged
	}
	return data, size <= max, nil
}
