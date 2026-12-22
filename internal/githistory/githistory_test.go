package githistory

import (
	"bytes"
	"context"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The tests make their repositories with the git program, which also says
// what the right answer is. The package itself never starts it.

func git(t testing.TB, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GIT_") { // a hook sets some for its own repository
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.invalid", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.invalid")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, stderr.String())
	}
	return strings.TrimSuffix(string(out), "\n")
}

func write(t testing.TB, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func save(t testing.TB, dir, message string) string {
	t.Helper()
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", message)
	return git(t, dir, "rev-parse", "HEAD")
}

func newRepo(t testing.TB, args ...string) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, append([]string{"init", "-q", "-b", "main"}, args...)...)
	return dir
}

// lines is a text of n lines, long enough for git to store its versions as
// deltas.
func lines(n int, last string) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("line number " + strconv.Itoa(i*i) + " of the file\n")
	}
	return b.String() + last + "\n"
}

// busy is a repository with every way a commit can be kept.
func busy(t *testing.T) string {
	dir := newRepo(t)
	write(t, dir, "a/big.txt", lines(400, "one"))
	write(t, dir, "a/b/c/deep.txt", "deep")
	write(t, dir, "same.txt", "deep") // one content, two paths
	write(t, dir, "empty", "")
	save(t, dir, "first")
	for i := range 12 {
		write(t, dir, "a/big.txt", lines(400+i, "v"+strconv.Itoa(i)))
		save(t, dir, "more")
	}
	if err := os.Symlink("same.txt", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "same.txt")); err != nil {
		t.Fatal(err)
	}
	save(t, dir, "link")
	git(t, dir, "checkout", "-q", "-b", "side", "HEAD~3")
	write(t, dir, "side.txt", "only on the side")
	save(t, dir, "side")
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "merge", "-q", "--no-ff", "-m", "merge", "side")
	git(t, dir, "branch", "-q", "-D", "side")
	// Kept by a tag only.
	git(t, dir, "checkout", "-q", "--detach")
	write(t, dir, "tagged.txt", "only at the tag")
	save(t, dir, "tagged")
	git(t, dir, "tag", "-a", "-m", "t", "v1")
	git(t, dir, "tag", "-a", "-m", "t", "v1-again", "v1") // a tag on a tag
	// Kept by a remote branch only.
	write(t, dir, "remote.txt", "only at the remote")
	git(t, dir, "update-ref", "refs/remotes/origin/x", save(t, dir, "remote"))
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("12", 20)+",module")
	git(t, dir, "commit", "-q", "-m", "a submodule")
	git(t, dir, "rm", "-q", "--cached", "module")
	git(t, dir, "commit", "-q", "-m", "no submodule")
	// Two entries of the stash.
	write(t, dir, "empty", "stashed one")
	git(t, dir, "stash", "-q")
	write(t, dir, "empty", "stashed two")
	git(t, dir, "stash", "-q")
	// Kept by another worktree only.
	other := filepath.Join(t.TempDir(), "other")
	git(t, dir, "worktree", "add", "-q", "--detach", other)
	write(t, other, "bisect.txt", "only at a ref of the other worktree")
	git(t, other, "update-ref", "refs/worktree/x", save(t, other, "ref"))
	git(t, other, "reset", "-q", "--hard", "HEAD~1")
	write(t, other, "elsewhere.txt", "only in the other worktree")
	save(t, other, "elsewhere")
	return dir
}

// each reads the history as path -> contents.
func each(t testing.TB, dir string) (map[string][]string, Stats) {
	t.Helper()
	got := map[string][]string{}
	st, err := tryEach(dir, func(v Version, b []byte) { got[v.Path] = append(got[v.Path], string(b)) })
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range got {
		slices.Sort(l)
	}
	return got, st
}

func tryEach(dir string, fn func(Version, []byte)) (Stats, error) {
	r, err := Open(dir)
	if err != nil {
		return Stats{}, err
	}
	defer r.Close()
	return r.Each(context.Background(), nil, func(v Version) error {
		b, ok, err := v.Read(1<<20, 0)
		if err == nil && ok {
			fn(v, b)
		}
		return err
	})
}

// oracle is the same as each, as git tells it.
func oracle(t testing.TB, dir string) (map[string][]string, int) {
	t.Helper()
	tips := []string{"rev-list", "--all", "--reflog"} // the reflogs of these repositories hold nothing more
	commits := strings.Fields(git(t, dir, tips...))
	type key struct{ path, id string }
	seen := map[key]bool{}
	want := map[string][]string{}
	for _, c := range commits {
		for l := range strings.SplitSeq(git(t, dir, "ls-tree", "-r", "-z", c), "\x00") {
			meta, path, ok := strings.Cut(l, "\t")
			if !ok || strings.HasPrefix(meta, "160000") {
				continue
			}
			id := strings.Fields(meta)[2]
			if k := (key{path, id}); !seen[k] {
				seen[k] = true
				// git() cuts one newline at the end; put it back.
				b := git(t, dir, "cat-file", "blob", id)
				if n, _ := strconv.Atoi(git(t, dir, "cat-file", "-s", id)); n == len(b)+1 {
					b += "\n"
				}
				want[path] = append(want[path], b)
			}
		}
	}
	for _, l := range want {
		slices.Sort(l)
	}
	return want, len(commits)
}

func same(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

// Every way git stores objects and refs gives the same history.
func TestEachGivesWhatGitHas(t *testing.T) {
	dir := busy(t)
	want, commits := oracle(t, dir)
	if len(want["a/big.txt"]) < 13 || want["tagged.txt"] == nil || want["remote.txt"] == nil || want["elsewhere.txt"] == nil || want["bisect.txt"] == nil || len(want["empty"]) != 3 || want["link"] == nil {
		t.Fatal("the fixture does not hold what the test is for")
	}
	checks := func(name string) {
		t.Helper()
		got, st := each(t, dir)
		if !same(got, want) {
			t.Errorf("%s: the history differs from what git has", name)
		}
		if st.Commits != commits || st.Missing != 0 || st.Submodules != 1 {
			t.Errorf("%s: %+v, want %d commits and one submodule", name, st, commits)
		}
	}
	checks("loose")
	git(t, dir, "repack", "-q", "-d") // some loose still, refs in files
	checks("a pack")
	git(t, dir, "gc", "-q", "--aggressive", "--prune=now")
	if b, _ := os.ReadFile(filepath.Join(dir, ".git", "packed-refs")); len(b) == 0 {
		t.Fatal("the refs are not packed")
	}
	checks("offset deltas")
	git(t, dir, "-c", "repack.useDeltaBaseOffset=false", "repack", "-a", "-d", "-f", "-q", "--depth=50")
	checks("named deltas")
	git(t, dir, "-c", "pack.indexVersion=2", "repack", "-a", "-d", "-q", "--write-midx")
	checks("an index over packs")
}

// The first commit that holds a version is the one it is given with.
func TestEachNamesTheFirstCommit(t *testing.T) {
	dir := newRepo(t)
	save(t, dir, "nothing")
	write(t, dir, "f", "x")
	want := save(t, dir, "f")
	write(t, dir, "g", "y")
	save(t, dir, "g")
	if err := os.Remove(filepath.Join(dir, "f")); err != nil {
		t.Fatal(err)
	}
	save(t, dir, "no f")
	found := ""
	if _, err := tryEach(dir, func(v Version, _ []byte) {
		if v.Path == "f" {
			found += v.Commit
		}
	}); err != nil {
		t.Fatal(err)
	}
	if found != want {
		t.Errorf("f is given with %q, want once, with %s", found, want)
	}
}

func TestAnEmptyRepositoryHasNoHistory(t *testing.T) {
	if got, st := each(t, newRepo(t)); len(got) != 0 || st != (Stats{}) {
		t.Errorf("%v %+v", got, st)
	}
}

// What is not here is counted, never passed over.
func TestWhatIsMissingIsCounted(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "f", "one")
	save(t, dir, "one")
	write(t, dir, "f", "two")
	save(t, dir, "two")
	full := filepath.ToSlash(dir)

	shallow := filepath.Join(t.TempDir(), "s")
	git(t, dir, "clone", "-q", "--depth=1", "file://"+full, shallow)
	got, st := each(t, shallow)
	if st.Missing != 1 || st.Commits != 1 || len(got["f"]) != 1 {
		t.Errorf("shallow clone: %v %+v", got, st)
	}

	// A clone that borrows its objects from another folder: it is not
	// followed there.
	borrowed := filepath.Join(t.TempDir(), "b")
	git(t, dir, "clone", "-q", "--shared", dir, borrowed)
	if _, st := each(t, borrowed); st.Missing == 0 || st.Commits != 0 {
		t.Errorf("borrowed objects: %+v", st)
	}

	// One version of a file is gone.
	id := git(t, dir, "rev-parse", "HEAD~1:f")
	if err := os.Remove(filepath.Join(dir, ".git", "objects", id[:2], id[2:])); err != nil {
		t.Fatal(err)
	}
	if got, st := each(t, dir); st.Missing != 1 || len(got["f"]) != 1 || st.Commits != 2 {
		t.Errorf("a missing file: %v %+v", got, st)
	}
	tree := git(t, dir, "rev-parse", "HEAD~1^{tree}")
	if err := os.Remove(filepath.Join(dir, ".git", "objects", tree[:2], tree[2:])); err != nil {
		t.Fatal(err)
	}
	if _, st := each(t, dir); st.Missing != 1 || st.Commits != 2 {
		t.Errorf("a missing folder: %+v", st)
	}
}

func TestATagOnAFileOrAFolderIsRead(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "d/f", "x")
	save(t, dir, "one")
	git(t, dir, "tag", "file", "HEAD:d/f")
	git(t, dir, "tag", "folder", "HEAD:d")
	got, st := each(t, dir)
	if st != (Stats{Commits: 1}) || !slices.Equal(got[TaggedFile], []string{"x"}) || len(got["f"]) != 1 || len(got["d/f"]) != 1 {
		t.Errorf("%v %+v", got, st)
	}
}

func TestReadKeepsToTheSizeAsked(t *testing.T) {
	dir := newRepo(t)
	text := lines(400, "a")
	write(t, dir, "f", text)
	save(t, dir, "a")
	write(t, dir, "f", lines(401, "b"))
	save(t, dir, "b")
	for _, how := range []string{"loose", "packed"} {
		if how == "packed" {
			git(t, dir, "gc", "-q", "--aggressive")
		}
		r, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		_, err = r.Each(context.Background(), nil, func(v Version) error {
			n++
			b, ok, err := v.Read(100, 10)
			if err != nil || ok || string(b) != text[:10] {
				t.Errorf("%s: over the size: %q %v %v", how, b, ok, err)
			}
			b, ok, err = v.Read(1<<20, 10)
			if err != nil || !ok || len(b) < len(text) {
				t.Errorf("%s: under the size: %d %v %v", how, len(b), ok, err)
			}
			return nil
		})
		if err != nil || n != 2 {
			t.Errorf("%s: %d versions, %v", how, n, err)
		}
		r.Close()
	}
}

// Refs that a setting keeps elsewhere are not the ones in .git.
func TestASettingThatMovesTheRefsIsRefused(t *testing.T) {
	for _, name := range []string{"config", "config.worktree"} {
		dir := newRepo(t)
		write(t, dir, "f", "x")
		save(t, dir, "one")
		write(t, dir, ".git/"+name, "[Extensions] RefStorage = files:///elsewhere\n")
		if _, err := Open(dir); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAWorktreeIsFollowed(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "f", "x")
	save(t, dir, "one")
	for _, args := range [][]string{{}, {"-c", "worktree.useRelativePaths=true"}} {
		other := filepath.Join(t.TempDir(), "other")
		git(t, dir, append(args, "worktree", "add", "-q", "--detach", other)...)
		if got, _ := each(t, other); len(got["f"]) != 1 {
			t.Errorf("%v: %v", args, got)
		}
	}
}

// A repository cannot lead cops to another one on this machine.
func TestGitFilesThatLeadElsewhereAreRefused(t *testing.T) {
	victim := newRepo(t)
	write(t, victim, "private.txt", "x")
	save(t, victim, "private")
	other := filepath.Join(t.TempDir(), "other")
	git(t, victim, "worktree", "add", "-q", "--detach", other)
	vgit := filepath.Join(victim, ".git")
	theirs := git(t, other, "rev-parse", "--absolute-git-dir")

	for name, build := range map[string]func(dir string){
		"the folder of a repository": func(dir string) { write(t, dir, ".git", "gitdir: "+vgit+"\n") },
		"a worktree of another":      func(dir string) { write(t, dir, ".git", "gitdir: "+theirs+"\n") },
		"a made-up folder": func(dir string) {
			write(t, dir, ".git", "gitdir: x\n")
			write(t, dir, "x/gitdir", "../.git\n")
			write(t, dir, "x/commondir", vgit+"\n")
			write(t, dir, "x/HEAD", "ref: refs/heads/main\n")
		},
		"a made-up folder with the name of a worktree": func(dir string) {
			write(t, dir, ".git", "gitdir: other\n")
			write(t, dir, "other/gitdir", "../.git\n")
			write(t, dir, "other/commondir", vgit+"\n")
			write(t, dir, "other/HEAD", "ref: refs/heads/main\n")
		},
		"another machine":                       func(dir string) { write(t, dir, ".git", "gitdir: //host/share\n") },
		"another machine, as Windows writes it": func(dir string) { write(t, dir, ".git", "gitdir: \\\\host\\share\n") },
		"no gitdir":                             func(dir string) { write(t, dir, ".git", vgit) },
		"a link": func(dir string) {
			if err := os.Symlink(vgit, filepath.Join(dir, ".git")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		dir := t.TempDir()
		build(dir)
		if _, err := Open(dir); !errors.Is(err, ErrPlace) {
			t.Errorf("%s: %v, want ErrPlace", name, err)
		}
	}

	// A link inside .git to objects or refs outside.
	for _, name := range []string{"objects", "refs"} {
		dir := newRepo(t)
		write(t, dir, "f", "x")
		save(t, dir, "one")
		if err := os.RemoveAll(filepath.Join(dir, ".git", name)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(vgit, name), filepath.Join(dir, ".git", name)); err != nil {
			t.Fatal(err)
		}
		_, err := tryEach(dir, func(v Version, _ []byte) { t.Errorf("%s: read %s", name, v.Path) })
		if err == nil {
			t.Errorf("%s led outside: no error", name)
		}
	}
}

// commondir names link/.., and link leads into another repository. Go
// cleans the name to this folder; macOS and Linux follow link first and
// reach the other repository, which has no worktree of this folder, so it
// is refused as a place. Windows cleans .. away before it opens a path, as
// Go does, so it reaches this folder: a made-up repository with no HEAD,
// which is damaged. Neither reads the other repository.
func TestAPathThatIsCleanedAndFollowedDifferentlyIsRefused(t *testing.T) {
	victim := newRepo(t)
	write(t, victim, "private.txt", "x")
	save(t, victim, "private")
	vgit := filepath.Join(victim, ".git")
	build := func(common string) string {
		real, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(vgit, "objects"), filepath.Join(real, "link")); err != nil {
			t.Fatal(err)
		}
		write(t, real, ".git", "gitdir: "+real+"/worktrees/x\n")
		write(t, real, "worktrees/x/gitdir", real+"/.git\n")
		write(t, real, "worktrees/x/commondir", real+common+"\n")
		write(t, real, "worktrees/x/HEAD", "ref: refs/heads/main\n")
		return real
	}
	want := ErrPlace
	if runtime.GOOS == "windows" {
		want = ErrDamaged
	}
	if _, err := Open(build("/link/..")); !errors.Is(err, want) {
		t.Errorf("link/..: %v, want %v", err, want)
	}
	// what Windows reaches, named as it is, on every system
	if _, err := Open(build("")); !errors.Is(err, ErrDamaged) {
		t.Errorf("this folder: %v, want ErrDamaged", err)
	}
}

func TestAPathToAnotherMachineIsNotFollowed(t *testing.T) {
	for _, p := range []string{`//host/share`, `\\host\share`, `/\host/share`} {
		if got, err := resolve("/x", p); !errors.Is(err, ErrPlace) {
			t.Errorf("%s: %q, %v", p, got, err)
		}
	}
}

func TestFormatsThatAreNotReadAreRefused(t *testing.T) {
	if _, err := Open(t.TempDir()); !errors.Is(err, ErrNone) {
		t.Errorf("no repository: %v", err)
	}
	dir := newRepo(t, "--object-format=sha256")
	write(t, dir, "f", "x")
	save(t, dir, "one")
	if _, err := tryEach(dir, func(Version, []byte) {}); !errors.Is(err, ErrFormat) {
		t.Errorf("SHA-256: %v", err)
	}
	git(t, dir, "gc", "-q")
	if _, err := tryEach(dir, func(Version, []byte) {}); !errors.Is(err, ErrFormat) {
		t.Errorf("SHA-256 packed: %v", err)
	}
	for _, name := range []string{"reftable/tables.list", "commondir", "info/grafts"} {
		dir = newRepo(t)
		write(t, dir, ".git/"+name, "../elsewhere\n")
		if _, err := Open(dir); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	dir = newRepo(t)
	write(t, dir, "f", "x")
	save(t, dir, "one")
	git(t, dir, "-c", "pack.indexVersion=1", "repack", "-a", "-d", "-q")
	if _, err := tryEach(dir, func(Version, []byte) {}); !errors.Is(err, ErrFormat) {
		t.Errorf("index version 1: %v", err)
	}
}

// A file a system leaves in the folder of the refs is not a ref.
func TestAFileThatIsNoRefIsPassedOver(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "f", "x")
	save(t, dir, "one")
	write(t, dir, ".git/refs/heads/.DS_Store", "\x00\x01")
	write(t, dir, ".git/refs/heads/x.lock", "")
	write(t, dir, ".git/worktrees/.DS_Store", "\x00\x01")
	if got, _ := each(t, dir); len(got["f"]) != 1 {
		t.Errorf("%v", got)
	}
	write(t, dir, ".git/refs/heads/broken", "not a name\n")
	if _, err := tryEach(dir, func(Version, []byte) {}); !errors.Is(err, ErrDamaged) {
		t.Errorf("a broken ref: %v", err)
	}
}

// A folder that git does not take for a repository is not an empty one.
func TestABrokenHeadIsRefused(t *testing.T) {
	for name, head := range map[string]string{"none": "", "words": "main", "outside refs": "ref: KEEP_HEAD"} {
		dir := t.TempDir()
		write(t, dir, ".git/objects/x", "")
		if head != "" {
			write(t, dir, ".git/HEAD", head+"\n")
		}
		if _, err := Open(dir); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestARefThatCannotBeFollowedIsNotQuiet(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "f", "x")
	save(t, dir, "one")
	write(t, dir, ".git/refs/remotes/origin/HEAD", "ref: refs/remotes/origin/gone\n") // usual
	if _, st := each(t, dir); st.Missing != 0 || st.Commits != 1 {
		t.Errorf("a stale ref: %+v", st)
	}
	write(t, dir, ".git/refs/heads/empty", "")
	if _, st := each(t, dir); st.Missing != 1 {
		t.Errorf("an empty ref: %+v", st)
	}
	for _, to := range []string{"KEEP_HEAD", "refs/../KEEP_HEAD"} {
		write(t, dir, ".git/refs/heads/x", "ref: "+to+"\n")
		if _, err := tryEach(dir, func(Version, []byte) {}); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", to, err)
		}
	}
}

// The main folder may stand on a commit that only its HEAD has.
func TestTheHeadOfTheMainFolderIsReadFromAWorktree(t *testing.T) {
	dir := newRepo(t)
	write(t, dir, "f", "x")
	save(t, dir, "one")
	other := filepath.Join(t.TempDir(), "other")
	git(t, dir, "worktree", "add", "-q", "--detach", other)
	git(t, dir, "checkout", "-q", "--detach")
	write(t, dir, "onlymain.txt", "x")
	save(t, dir, "two")
	if got, _ := each(t, other); len(got["onlymain.txt"]) != 1 {
		t.Errorf("%v", got)
	}
}

func TestEachStopsWhenAsked(t *testing.T) {
	dir := busy(t)
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	_, err = r.Each(ctx, nil, func(Version) error { n++; cancel(); return nil })
	if !errors.Is(err, context.Canceled) || n != 1 {
		t.Errorf("%d versions after the stop, %v", n, err)
	}
	stop := errors.New("stop")
	if _, err := r.Each(context.Background(), nil, func(Version) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("the error of fn: %v", err)
	}
}

// A folder pass says yes to is not read at that commit, and is read at a
// commit where pass says no; beside names the regular files of the folder
// that holds it, at that commit.
func TestEachPassesOverFolders(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	write := func(name, text string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("mark", "x\n")
	write("skip/a.txt", "a\n")
	write("sub/skip/b.txt", "b\n")
	write("sub/mark/c.txt", "c\n")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "one")
	one := git(t, dir, "rev-parse", "HEAD")
	git(t, dir, "rm", "-q", "mark")
	git(t, dir, "commit", "-q", "-m", "two")
	two := git(t, dir, "rev-parse", "HEAD")
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var asked, got []string
	pass := func(d string, beside func(string) bool) bool {
		asked = append(asked, d)
		return path.Base(d) == "skip" && beside("mark")
	}
	if _, err := r.Each(context.Background(), pass, func(v Version) error {
		got = append(got, v.Path+"@"+map[string]string{one: "one", two: "two"}[v.Commit])
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	// sub/skip is read: sub holds a folder named mark, not a file.
	want := []string{"mark@one", "skip/a.txt@two", "sub/mark/c.txt@one", "sub/skip/b.txt@one"}
	if !slices.Equal(got, want) {
		t.Errorf("read %v, want %v", got, want)
	}
	if !slices.Contains(asked, "sub/skip") || !slices.Contains(asked, "sub/mark") {
		t.Errorf("asked about %v, want every folder", asked)
	}
}

func TestNoNetworkAndNoProgram(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range f.Imports {
			p := strings.Trim(i.Path.Value, `"`)
			if p == "os/exec" || p == "syscall" || p == "unsafe" || p == "plugin" || p == "net" || strings.HasPrefix(p, "net/") || strings.Contains(p, "golang.org/x/sys") {
				t.Errorf("%s imports %s", name, p)
			}
		}
	}
}

// within fails a test whose work runs long: hostile input must cost little.
func within(t *testing.T, name string, fn func()) {
	t.Helper()
	start := time.Now()
	fn()
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("%s took %v", name, d)
	}
}

// A .git folder that cannot be opened is no place to read.
func TestAGitFolderThatCannotBeOpenedIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("a folder mode stops neither Windows nor root")
	}
	dir := newRepo(t)
	dotgit := filepath.Join(dir, ".git")
	if err := os.Chmod(dotgit, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dotgit, 0o755) })
	if _, err := Open(dir); !errors.Is(err, ErrPlace) {
		t.Errorf("%v, want ErrPlace", err)
	}
}

// worktree adds a worktree to a new repository and returns its folder and
// the folder in .git/worktrees that holds its HEAD.
func worktree(t *testing.T) (dir, own string) {
	t.Helper()
	repo := newRepo(t)
	write(t, repo, "f", "x")
	save(t, repo, "one")
	dir = filepath.Join(t.TempDir(), "other")
	git(t, repo, "worktree", "add", "-q", "--detach", dir)
	return dir, git(t, dir, "rev-parse", "--absolute-git-dir")
}

// padded is the line s with blanks after it, n bytes in all. The blanks are
// trimmed off where the line is read.
func padded(s string, n int) string {
	return s + strings.Repeat(" ", n-len(s)-1) + "\n"
}

func opens(t *testing.T, dir string) error {
	t.Helper()
	r, err := Open(dir)
	if err == nil {
		r.Close()
	}
	return err
}

// The .git file of a worktree and the gitdir file it leads to are read up
// to 4096 bytes; one byte more is refused, also when it is only blanks.
func TestWorktreeFilesAreReadUpToTheirBound(t *testing.T) {
	for _, n := range []int{4096, 4097} {
		dir, own := worktree(t)
		write(t, dir, ".git", padded("gitdir: "+own, n))
		if err := opens(t, dir); (n == 4096) != (err == nil) || err != nil && !errors.Is(err, ErrPlace) {
			t.Errorf(".git of %d bytes: %v", n, err)
		}
		dir, own = worktree(t)
		write(t, own, "gitdir", padded(filepath.Join(dir, ".git"), n))
		if err := opens(t, dir); (n == 4096) != (err == nil) || err != nil && !errors.Is(err, ErrPlace) {
			t.Errorf("gitdir of %d bytes: %v", n, err)
		}
	}
}

// Each folder a worktree names must be there.
func TestAWorktreeFolderThatIsNotThereIsRefused(t *testing.T) {
	gone := t.TempDir()
	write(t, gone, ".git", "gitdir: no-such-folder\n")
	if err := opens(t, gone); !errors.Is(err, ErrPlace) {
		t.Errorf("its own folder: %v, want ErrPlace", err)
	}
	dir, own := worktree(t)
	write(t, own, "commondir", "no-such-folder\n")
	if err := opens(t, dir); !errors.Is(err, ErrPlace) {
		t.Errorf("the shared folder: %v, want ErrPlace", err)
	}
}

// A worktree folder without commondir is refused, also when a link makes
// it list itself as a worktree of its own.
func TestAWorktreeWithoutCommondirIsRefused(t *testing.T) {
	dir, own := worktree(t)
	if err := os.Remove(filepath.Join(own, "commondir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(own, "worktrees"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(own, "worktrees", filepath.Base(own))); err != nil {
		t.Skip("no links here:", err)
	}
	if err := opens(t, dir); !errors.Is(err, ErrPlace) {
		t.Errorf("%v, want ErrPlace", err)
	}
}

// HEAD and the settings are read only as plain files: a link is damage,
// even to a good HEAD beside it.
func TestALinkedHeadIsRefused(t *testing.T) {
	dir := newRepo(t)
	head := filepath.Join(dir, ".git", "HEAD")
	if err := os.Rename(head, head+"2"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("HEAD2", head); err != nil {
		t.Skip("no links here:", err)
	}
	if err := opens(t, dir); !errors.Is(err, ErrDamaged) {
		t.Errorf("%v, want ErrDamaged", err)
	}
}

// A settings file of exactly the bound is read to its last byte: zeros,
// then the word that refuses the repository.
func TestASettingsFileOfTheBoundIsReadWhole(t *testing.T) {
	dir := newRepo(t)
	const word = "refstorage"
	config := filepath.Join(dir, ".git", "config")
	if err := os.Truncate(config, maxSmall-int64(len(word))); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(config, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(word); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := opens(t, dir); !errors.Is(err, ErrFormat) {
		t.Errorf("%v, want ErrFormat from the word at the end", err)
	}
}

// A HEAD past the bound is too large, not damaged. Truncate makes the file
// without writing its bytes.
func TestAHeadPastTheBoundIsTooLarge(t *testing.T) {
	dir := newRepo(t)
	if err := os.Truncate(filepath.Join(dir, ".git", "HEAD"), maxSmall+1); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrTooLarge) {
		t.Errorf("%v, want ErrTooLarge", err)
	}
}

// A refused repository leaves no file open: cops may open many in a run.
func TestARefusedRepositoryLeavesNoFileOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("open files are counted in /dev/fd")
	}
	for name, build := range map[string]func(dir string){
		"a worktree without its files": func(dir string) {
			write(t, dir, ".git", "gitdir: x\n")
			write(t, dir, "x/HEAD", "ref: refs/heads/main\n")
		},
		"commondir": func(dir string) {
			write(t, dir, ".git/HEAD", "ref: refs/heads/main\n")
			write(t, dir, ".git/commondir", "..\n")
		},
		"a bad HEAD": func(dir string) { write(t, dir, ".git/HEAD", "main\n") },
		"refs kept elsewhere": func(dir string) {
			write(t, dir, ".git/HEAD", "ref: refs/heads/main\n")
			write(t, dir, ".git/config", "[extensions]\n\trefStorage = reftable\n")
		},
	} {
		dir := t.TempDir()
		build(dir)
		before := openFiles(t)
		for range 20 {
			if r, err := Open(dir); err == nil {
				r.Close()
				t.Fatalf("%s: opened", name)
			}
		}
		if after := openFiles(t); after > before {
			t.Errorf("%s: %d files open after 20 refusals, %d before", name, after, before)
		}
	}
}

func openFiles(t *testing.T) int {
	t.Helper()
	fds, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(fds)
}
