package secret

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/engine"
)

var testCfg = Config{Rules: []byte(testRules)}

func TestFindingsHaveRelativePathsAndLines(t *testing.T) {
	root := writeTree(t, map[string]string{
		"sub/dir/a.txt": "one\ntwo\nx " + tok("0001") + "\nfour\n" + tok("0002") + "\n",
		"b.txt":         tok("0003"),
	})
	fs, sum := scan(t, testCfg, root)
	want := []string{"test-token@b.txt:1", "test-token@sub/dir/a.txt:3", "test-token@sub/dir/a.txt:5"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if sum.Files != 2 {
		t.Errorf("files = %d, want 2", sum.Files)
	}
	for _, f := range fs {
		if f.Status != "new" || len(f.Engines) != 1 || f.Engines[0] != Name || f.Kind != "secret" {
			t.Errorf("finding %s: status %s engines %v kind %s", f.Rule, f.Status, f.Engines, f.Kind)
		}
	}
}

// The same value twice in a file is one finding with two places.
func TestSameValueTwiceIsOneFinding(t *testing.T) {
	root := writeTree(t, map[string]string{"a.txt": tok("0001") + "\n\n" + tok("0001") + "\n"})
	fs, _ := scan(t, testCfg, root)
	if len(fs) != 1 || len(fs[0].Locations) != 2 {
		t.Fatalf("found %v, want one finding at two places", where(fs))
	}
	if !slices.Equal(where(fs), []string{"test-token@a.txt:1", "test-token@a.txt:3"}) {
		t.Errorf("places = %v", where(fs))
	}
}

func TestWalkSkips(t *testing.T) {
	root := writeTree(t, map[string]string{
		".git/HEAD":         "ref: refs/heads/main\n", // the root's own git folder is skipped
		".git/config":       tok("0001"),
		"sub/.git/x":        tok("0002"),
		"bin.dat":           "abc\x00" + tok("0003"),
		"big.txt":           strings.Repeat("a", 200) + tok("0004"),
		"ok.txt":            tok("0005"),
		"late-nul.txt":      strings.Repeat("a", binaryWindow) + "\x00" + tok("0006"),
		"dir.git/ok.txt":    tok("0007"),
		"outside/other.txt": tok("0008"),
	})
	if err := os.Symlink(filepath.Join(root, "outside"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "ok.txt"), filepath.Join(root, "file-link")); err != nil {
		t.Fatal(err)
	}
	fs, sum := scan(t, Config{Rules: []byte(testRules), MaxFileSize: 100 + int64(binaryWindow)}, root)
	want := []string{"test-token@big.txt:1", "test-token@dir.git/ok.txt:1", "test-token@late-nul.txt:1", "test-token@ok.txt:1", "test-token@outside/other.txt:1", "test-token@sub/.git/x:1"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if sum.Binary != 1 || sum.TooLarge != 0 || sum.NotRegular != 2 || sum.Files != 6 {
		t.Errorf("summary = %+v", sum)
	}
	_, sum = scan(t, Config{Rules: []byte(testRules), MaxFileSize: 100}, root)
	if sum.TooLarge != 2 { // big.txt and late-nul.txt
		t.Errorf("too large = %d, want 2", sum.TooLarge)
	}
}

// Text in UTF-16, with or without a byte-order mark, and UTF-8 with a
// byte-order mark is read as text, with its own line numbers.
func TestUTF16AndByteOrderMarkTextIsScanned(t *testing.T) {
	text := "one\n" + tok("0001") + "\n"
	root := writeTree(t, map[string]string{
		"le-mark.txt":   "\xff\xfe" + utf16Of(text, false),
		"be-mark.txt":   "\xfe\xff" + utf16Of(text, true),
		"le.txt":        utf16Of(text, false),
		"be.txt":        utf16Of(text, true),
		"utf8-mark.txt": "\xef\xbb\xbf" + text,
	})
	fs, sum := scan(t, testCfg, root)
	want := []string{"test-token@be-mark.txt:2", "test-token@be.txt:2", "test-token@le-mark.txt:2", "test-token@le.txt:2", "test-token@utf8-mark.txt:2"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if want := (Summary{Files: 5}); sum != want {
		t.Errorf("summary %+v, want %+v", sum, want)
	}
}

// Without a mark, content is read as UTF-16 only when at least half its
// code units have a zero byte on one side and at least eight times as
// many as on the other side, and no unit is zero on both sides. Content
// that misses a bound, or has such a unit, has a NUL byte and is binary.
func TestUTF16GuessWithoutAMark(t *testing.T) {
	rep := strings.Repeat
	swap := func(s string) string { // the other byte order
		b := []byte(s)
		for i := 0; i+1 < len(b); i += 2 {
			b[i], b[i+1] = b[i+1], b[i]
		}
		return string(b)
	}
	cases := []struct {
		name, content string
		read          bool
	}{
		{"half", rep("a\x00", 10) + rep("ab", 10), true},
		{"less than half", rep("a\x00", 10) + rep("ab", 12), false},
		{"eight times", rep("a\x00", 16) + rep("\x00a", 2), true},
		{"less than eight times", rep("a\x00", 16) + rep("\x00a", 3), false},
		{"a unit zero on both sides", rep("a\x00", 16) + "\x00\x00", false},
	}
	for _, c := range cases {
		for order, content := range map[string]string{"little": c.content, "big": swap(c.content)} {
			t.Run(c.name+"/"+order, func(t *testing.T) {
				_, sum := scan(t, testCfg, writeTree(t, map[string]string{"a.dat": content}))
				want := Summary{Binary: 1}
				if c.read {
					want = Summary{Files: 1}
				}
				if sum != want {
					t.Errorf("summary %+v, want %+v", sum, want)
				}
			})
		}
	}
}

// A surrogate pair decodes to one character, and a lone high surrogate at
// the end, before an odd last byte, decodes to U+FFFD.
func TestUTF16SurrogatePairs(t *testing.T) {
	rules := "[[rules]]\nid = \"pair\"\nregex = '''\\x{1F600}(tok_[a-z0-9]{12,})'''\n"
	root := writeTree(t, map[string]string{
		"pair.txt": "\xff\xfe" + utf16Of("x \U0001F600"+tok("0001")+"\n", false),
		"end.txt":  "\xff\xfe" + utf16Of("\U0001F600"+tok("0002")+"\n", false) + "\x3d\xd8" + "z",
	})
	fs, sum := scan(t, Config{Rules: []byte(rules)}, root)
	if got, want := where(fs), []string{"pair@end.txt:1", "pair@pair.txt:1"}; !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if sum.Files != 2 {
		t.Errorf("summary %+v, want two files read", sum)
	}
}

// The byte-order mark of UTF-8 is not part of the text, so a rule that
// anchors at the start of the text matches after it.
func TestUTF8MarkIsNotText(t *testing.T) {
	rules := "[[rules]]\nid = \"start\"\nregex = '''\\A(tok_[a-z0-9]{12,})'''\n"
	fs, _ := scan(t, Config{Rules: []byte(rules)}, writeTree(t, map[string]string{"a.txt": "\xef\xbb\xbf" + tok("0001") + "\n"}))
	if got, want := where(fs), []string{"start@a.txt:1"}; !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
}

// A file read as UTF-16 is checked as it is on disk too, so plain text
// among the UTF-16 is not lost to the decoding.
func TestPlainTextInAUTF16FileIsScanned(t *testing.T) {
	root := writeTree(t, map[string]string{
		"mark.txt":    "\xff\xfe" + "x " + tok("0002") + "\n",
		"no-mark.txt": utf16Of(strings.Repeat("padding\n", 20), false) + tok("0003") + "\n",
	})
	fs, sum := scan(t, testCfg, root)
	want := []string{"test-token@mark.txt:1", "test-token@no-mark.txt:21"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if sum.Files != 2 || sum.Binary != 0 {
		t.Errorf("summary %+v, want two files read", sum)
	}
}

// Names of key and credential files, in any case, and a PEM header in the
// first 8000 bytes say a file holds text, so a NUL byte in it is
// unreadable, not binary. A certificate name is binary only for DER, whose
// first byte is 0x30. Over the size limit, a file that says text is too
// large, not binary.
func TestNamesAndContentThatSayText(t *testing.T) {
	nul := "abc\x00" + tok("0001")
	pem := "-----BEGIN " + "CERTIFICATE-----\n"
	der := "\x30\x82\x01\x00" + tok("0002")
	cases := []struct {
		name, content string
		text          bool
	}{
		{"id_rsa", nul, true}, {"id_dsa", nul, true}, {"id_ecdsa", nul, true},
		{"id_ed25519", nul, true}, {"ID_RSA", nul, true}, {"credentials", nul, true},
		{".envrc", nul, true}, {".pypirc", nul, true}, {".git-credentials", nul, true},
		{".netrc", nul, true}, {".npmrc", nul, true}, {".dockercfg", nul, true},
		{"kubeconfig", nul, true}, {"Dockerfile", nul, true}, {"DOCKERFILE", nul, true},
		{"prod.tfstate", nul, true}, {"prod.tfvars", nul, true}, {"key.ppk", nul, true},
		{"vpn.ovpn", nul, true}, {"nb.ipynb", nul, true}, {"app.LOG", nul, true},
		{".ENV", nul, true}, {".Env.Local", nul, true},
		{"blob.bin", "x\x00" + pem, true},
		{"late.bin", "x\x00" + strings.Repeat("a", binaryWindow) + pem, false},
		{"cert.crt", nul, true}, {"cert.CER", nul, true}, {"cert.der", nul, true},
		{"cert.crt", der, false}, {"cert.cer", der, false}, {"cert.DER", der, false},
		{"photo.png", nul, false}, {"data", nul, false}, {"id_rsa.old", nul, false},
		{".envy", nul, false},
	}
	for _, c := range cases {
		t.Run(c.name+"/"+strconv.Quote(c.content[:2]), func(t *testing.T) {
			root := writeTree(t, map[string]string{c.name: c.content})
			fs, sum := scan(t, testCfg, root)
			want, over := Summary{Binary: 1}, Summary{Binary: 1}
			if c.text {
				want, over = Summary{Unreadable: 1}, Summary{TooLarge: 1}
			}
			if len(fs) != 0 || sum != want {
				t.Errorf("found %v, summary %+v, want none and %+v", where(fs), sum, want)
			}
			if _, sum = scan(t, Config{Rules: []byte(testRules), MaxFileSize: 10}, root); sum != over {
				t.Errorf("over the limit: summary %+v, want %+v", sum, over)
			}
		})
	}
}

// A file that starts with the byte-order mark of UTF-32 is not read and is
// counted unsupported, whatever its name. Text read as UTF-16 that holds
// U+0000 in its first 8000 bytes is not read and is counted unreadable,
// with a mark or without, whatever its name.
func TestUTF32AndNULInUTF16TextAreNotRead(t *testing.T) {
	text := "one\n" + tok("0001") + "\n"
	root := writeTree(t, map[string]string{
		"le32.txt":     "\xff\xfe\x00\x00" + utf32Of(text, false),
		"be32":         "\x00\x00\xfe\xff" + utf32Of(text, true),
		"le16-nul":     "\xff\xfe" + utf16Of("a\x00"+text, false),
		"be16-nul.txt": "\xfe\xff" + utf16Of("a\x00"+text, true),
		// No mark: the first 8000 bytes have no zero unit, so the guess
		// takes it for UTF-16; its decoded text has U+0000 at byte 4500.
		"no-mark-nul": utf16Of(strings.Repeat("a", 4500)+"\x00"+text, false),
	})
	fs, sum := scan(t, testCfg, root)
	if len(fs) != 0 {
		t.Errorf("found %v, want none", where(fs))
	}
	if want := (Summary{Unsupported: 2, Unreadable: 3}); sum != want {
		t.Errorf("summary %+v, want %+v", sum, want)
	}
	// Over the size limit UTF-32 is still unsupported; the rest is too large.
	_, sum = scan(t, Config{Rules: []byte(testRules), MaxFileSize: 10}, root)
	if want := (Summary{Unsupported: 2, TooLarge: 3}); sum != want {
		t.Errorf("over the limit: summary %+v, want %+v", sum, want)
	}
}

// A NUL byte in a file whose name says it holds text does not make it
// binary: it is not read, and counted unreadable, which a gate sees. A file
// with no such name stays binary.
func TestNULInATextNamedFileIsUnreadable(t *testing.T) {
	root := writeTree(t, map[string]string{
		"app.js":            "abc\x00" + tok("0001"),
		".env":              "\x00" + tok("0002"),
		"config/.env.local": "\x00" + tok("0003"),
		"keys/deploy.PEM":   "-----\x00" + tok("0004"),
		"photo.png":         "abc\x00" + tok("0005"),
		"data":              "abc\x00" + tok("0006"),
	})
	fs, sum := scan(t, testCfg, root)
	if len(fs) != 0 {
		t.Errorf("found %v, want none", where(fs))
	}
	if want := (Summary{Unreadable: 4, Binary: 2}); sum != want {
		t.Errorf("summary %+v, want %+v", sum, want)
	}
	// Over the size limit such a file is too large, not binary.
	_, sum = scan(t, Config{Rules: []byte(testRules), MaxFileSize: 10}, root)
	if want := (Summary{TooLarge: 4, Binary: 2}); sum != want {
		t.Errorf("over the limit: summary %+v, want %+v", sum, want)
	}
}

// A link whose target is out of the scan root is not followed and is
// counted apart from the other links, as a part that was not checked.
func TestLinkOutOfTheRootIsCounted(t *testing.T) {
	outside := writeTree(t, map[string]string{"secret.txt": tok("0001")})
	root := writeTree(t, map[string]string{"in.txt": "clean\n", "sub/x.txt": "clean\n"})
	for target, link := range map[string]string{
		filepath.Join(outside, "secret.txt"): "file-out",
		outside:                              "dir-out",
		filepath.Join("..", "..", "nowhere"): "sub/dangling-out",
		filepath.Dir(root):                   "parent-out",
		filepath.Join(root, "in.txt"):        "file-in",
		"x.txt":                              "sub/rel-in",
		filepath.Join(root, "sub"):           "dir-in",
		"missing.txt":                        "dangling-in",
	} {
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}
	fs, sum := scan(t, testCfg, root)
	if len(fs) != 0 {
		t.Errorf("found %v, want none", where(fs))
	}
	if want := (Summary{Files: 2, OutOfRoot: 4, NotRegular: 4}); sum != want {
		t.Errorf("summary %+v, want %+v", sum, want)
	}
}

// A link that a global path allowlist skips is counted allowed, as a file
// there is, wherever it points. A link out of the root that no allowlist
// skips is still counted out of the root.
func TestSkippedLinkIsAllowed(t *testing.T) {
	outside := writeTree(t, map[string]string{"python": "x\n"})
	root := writeTree(t, map[string]string{".venv/lib/a.txt": "clean\n", "a.txt": "clean\n"})
	for target, link := range map[string]string{
		filepath.Join(outside, "python"): ".venv/bin/python",
		outside:                          ".venv/lib/home",
		"a.txt":                          ".venv/lib/in",
		filepath.Join(outside, "x"):      "out",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, link)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}
	rules := "[allowlist]\npaths = ['''^\\.venv/''']\n" + testRules
	_, sum := scan(t, Config{Rules: []byte(rules)}, root)
	if want := (Summary{Files: 1, AllowedFiles: 4, OutOfRoot: 1}); sum != want {
		t.Errorf("summary %+v, want %+v", sum, want)
	}
}

// The root's own .git folder is skipped only when it is a git repository,
// which the HEAD file marks. A folder merely named .git with no HEAD is
// content, and its files are scanned.
func TestRootGitFolderIsSkippedOnlyWithHead(t *testing.T) {
	secret := tok("0001")
	withHead := writeTree(t, map[string]string{
		".git/HEAD":  "ref: refs/heads/main\n",
		".git/c.txt": secret + "\n",
		"a.txt":      secret + "\n",
	})
	fs, _ := scan(t, Config{Rules: []byte(testRules)}, withHead)
	if got := where(fs); !slices.Equal(got, []string{"test-token@a.txt:1"}) {
		t.Errorf("a real .git: found %v, want only a.txt", got)
	}
	noHead := writeTree(t, map[string]string{
		".git/c.txt": secret + "\n",
		"a.txt":      secret + "\n",
	})
	fs, _ = scan(t, Config{Rules: []byte(testRules)}, noHead)
	if got := where(fs); !slices.Equal(got, []string{"test-token@.git/c.txt:1", "test-token@a.txt:1"}) {
		t.Errorf("a .git with no HEAD: found %v, want both", got)
	}
}

// venvMarker is the pyvenv.cfg that python -m venv writes.
const venvMarker = "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.12.1\n"

// linkOut makes each link (slash path under root) point to a file of the
// same name in a new folder out of root.
func linkOut(t *testing.T, root string, links ...string) {
	t.Helper()
	outside := t.TempDir()
	for _, link := range links {
		p := filepath.Join(root, filepath.FromSlash(link))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, filepath.Base(p)), p); err != nil {
			t.Fatal(err)
		}
	}
}

// Every file of a Python virtual environment is scanned, its activation
// scripts and installed packages too. Only the links to its interpreter
// that point out of the scan root are let through, and counted apart.
func TestVirtualEnvironmentFilesAreScanned(t *testing.T) {
	root := writeTree(t, map[string]string{
		"app.py":             "print(1)\n",
		".venv/pyvenv.cfg":   venvMarker,
		".venv/bin/activate": "export X=1\n" + tok("0001") + "\n",
		".venv/lib/python3.12/site-packages/pkg/conf.py": "x = 1\n" + tok("0002") + "\n",
	})
	linkOut(t, root, ".venv/bin/python", ".venv/bin/python3", ".venv/bin/python3.12", ".venv/bin/pypy3")
	fs, sum := scan(t, testCfg, root)
	want := []string{"test-token@.venv/bin/activate:2", "test-token@.venv/lib/python3.12/site-packages/pkg/conf.py:2"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if want := (Summary{Files: 4, VenvLinks: 4}); sum != want {
		t.Errorf("summary %+v, want %+v", sum, want)
	}
}

// The folders a package manager installed into are passed over: a
// node_modules folder beside a package.json or an npm, pnpm, Yarn or Bun
// lockfile (.pnpm in it too), and in a vendor-dir Composer filled from the
// lock beside its composer.json, composer/, bin/ and the folder of each
// package of that lock. Each folder passed over counts once; anything else
// in vendor is read.
func TestInstalledPackageFoldersAreNotWalked(t *testing.T) {
	root := writeTree(t, map[string]string{
		"app.txt":               tok("0001"),
		"package.json":          `{"name": "app"}`,
		"node_modules/pkg/a.js": tok("0002"),
		"node_modules/.pnpm/x@1/node_modules/x/b.js": tok("0003"),
		"web/yarn.lock":                  "",
		"web/node_modules/y/c.js":        tok("0004"),
		"packages/a/package.json":        `{"name": "a"}`,
		"packages/a/node_modules/z/i.js": tok("0008"),
		"composer.json":                  `{"name": "acme/app"}`,
		"composer.lock":                  `{"packages": [{"name": "acme/lib", "version": "1.0.0"}]}`,
		"vendor/composer/installed.json": `{"packages": []}`,
		"vendor/acme/lib/d.php":          tok("0005"),
		"vendor/other/e.php":             tok("0006"),
		"vendor/autoload.php":            tok("0007"),
	})
	fs, sum := scan(t, testCfg, root)
	want := []string{"test-token@app.txt:1", "test-token@vendor/autoload.php:1", "test-token@vendor/other/e.php:1"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	// node_modules, web/node_modules, packages/a/node_modules,
	// vendor/composer and vendor/acme/lib.
	if sum.Installed != 5 || sum.Allowed != 0 {
		t.Errorf("summary %+v, want 5 installed and none allowed", sum)
	}
}

// The engine names the folders it passed over: the first ten, sorted, and
// the count says how many there were.
func TestInstalledFoldersAreNamed(t *testing.T) {
	files := map[string]string{}
	for i := range 12 {
		files[fmt.Sprintf("app%02d/package.json", i)] = "{}"
		files[fmt.Sprintf("app%02d/node_modules/p/a.js", i)] = tok("0001")
	}
	res, err := New(testCfg).Run(context.Background(), engine.Target{Root: writeTree(t, files)})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{}
	for i := range engine.MaxInstalled {
		want = append(want, fmt.Sprintf("app%02d/node_modules", i))
	}
	if !slices.Equal(res.Installed, want) || res.Counts[engine.CountInstalled] != 12 || len(res.Findings) != 0 {
		t.Errorf("folders %v, installed %d, %d findings; want %v, 12 and none", res.Installed, res.Counts[engine.CountInstalled], len(res.Findings), want)
	}
}

// A folder name the report cannot hold is counted and not named, so a
// hostile repository cannot fail the scan with it.
func TestInstalledFolderNamesTheReportCannotHold(t *testing.T) {
	s := &tally{passed: map[string]bool{"\xff/node_modules": true, "node_modules": true}}
	if got := s.installed(); !slices.Equal(got, []string{"node_modules"}) {
		t.Errorf("named %q, want node_modules only", got)
	}
}

// A node_modules folder with no package.json and no lockfile beside it
// holds a project's own code, not packages a package manager installed: it
// is walked, also when the root has a package.json, and also when the
// package.json beside it is not a regular file.
func TestNodeModulesWithoutManifestIsWalked(t *testing.T) {
	root := writeTree(t, map[string]string{
		"package.json":                   `{"name": "app"}`,
		"package-lock.json":              `{}`,
		"src/node_modules/app/config.js": tok("0001"),
		"lib/node_modules/settings.env":  tok("0002"),
		"odd/package.json/x":             "",
		"odd/node_modules/q.js":          tok("0003"),
		"node_modules/pkg/a.js":          tok("0004"),
	})
	fs, sum := scan(t, testCfg, root)
	want := []string{"test-token@lib/node_modules/settings.env:1", "test-token@odd/node_modules/q.js:1", "test-token@src/node_modules/app/config.js:1"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if sum.Installed != 1 {
		t.Errorf("installed %d, want 1 (node_modules beside package.json)", sum.Installed)
	}
}

// Without a composer.lock, or before Composer filled the vendor-dir, vendor
// is read like any other folder. A scan root named node_modules is walked:
// the person asked for it.
func TestInstalledFoldersNeedTheirMarks(t *testing.T) {
	root := writeTree(t, map[string]string{
		"composer.json":         `{"name": "acme/app"}`,
		"vendor/acme/lib/a.php": tok("0001"),
	})
	fs, sum := scan(t, testCfg, root)
	if got := where(fs); !slices.Equal(got, []string{"test-token@vendor/acme/lib/a.php:1"}) || sum.Installed != 0 {
		t.Errorf("no lock: found %v, %+v", got, sum)
	}
	nm := filepath.Join(t.TempDir(), "node_modules")
	if err := os.MkdirAll(filepath.Join(nm, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nm, "pkg", "a.js"), []byte(tok("0002")), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, sum = scan(t, testCfg, nm)
	if got := where(fs); !slices.Equal(got, []string{"test-token@pkg/a.js:1"}) || sum.Installed != 0 {
		t.Errorf("root named node_modules: found %v, %+v", got, sum)
	}
}

// A pyvenv.cfg helps only when it is a regular file of at most 4 KiB with a
// home line, in a folder below the scan root, and then only for a link out
// of the root that is directly under bin/ or Scripts/ and named as an
// interpreter. Every other link out of the root is counted out_of_root, and
// every file is scanned whatever the marker.
func TestVirtualEnvironmentMarkerIsChecked(t *testing.T) {
	cases := []struct {
		name   string
		files  map[string]string
		links  []string
		marker string // a pyvenv.cfg that is a link to this file of the tree
		sub    string // the scan root, below the tree
		want   Summary
	}{
		{name: "an empty marker", files: map[string]string{"env/pyvenv.cfg": ""}, links: []string{"env/bin/python"}, want: Summary{Files: 2, OutOfRoot: 1}},
		{name: "a marker without home", files: map[string]string{"env/pyvenv.cfg": "version = 3.12.1\n"}, links: []string{"env/bin/python"}, want: Summary{Files: 2, OutOfRoot: 1}},
		{name: "a home without a value", files: map[string]string{"env/pyvenv.cfg": "home =\n"}, links: []string{"env/bin/python"}, want: Summary{Files: 2, OutOfRoot: 1}},
		{name: "a marker over 4 KiB", files: map[string]string{"env/pyvenv.cfg": venvMarker + strings.Repeat("#\n", 2048)}, links: []string{"env/bin/python"}, want: Summary{Files: 2, OutOfRoot: 1}},
		{name: "a marker of 4 KiB", files: map[string]string{"env/pyvenv.cfg": venvMarker + strings.Repeat("#", 4096-len(venvMarker))}, links: []string{"env/bin/python"}, want: Summary{Files: 2, VenvLinks: 1}},
		{name: "a marker that is a link", files: map[string]string{"real.cfg": venvMarker}, marker: "real.cfg", links: []string{"env/bin/python"}, want: Summary{Files: 2, OutOfRoot: 1, NotRegular: 1}},
		{name: "a marker that is a folder", files: map[string]string{"env/pyvenv.cfg/x": "x = 1\n"}, links: []string{"env/bin/python"}, want: Summary{Files: 2, OutOfRoot: 1}},
		{name: "a marker at the scan root", files: map[string]string{"env/pyvenv.cfg": venvMarker}, links: []string{"env/bin/python"}, sub: "env", want: Summary{Files: 2, OutOfRoot: 1}},
		{name: "a marker above the scan root", files: map[string]string{"env/pyvenv.cfg": venvMarker}, links: []string{"env/bin/python"}, sub: "env/bin", want: Summary{OutOfRoot: 1}},
		{name: "another name under bin", files: map[string]string{"env/pyvenv.cfg": venvMarker}, links: []string{"env/bin/python", "env/bin/node", "env/bin/python2", "env/bin/python3.x", "env/bin/pythonw", "env/bin/python.exe"}, want: Summary{Files: 2, VenvLinks: 1, OutOfRoot: 5}},
		{name: "an interpreter name elsewhere", files: map[string]string{"env/pyvenv.cfg": venvMarker}, links: []string{"env/lib/python", "env/bin/sub/python", "env/python", "env/Scripts/python"}, want: Summary{Files: 2, OutOfRoot: 4}},
		{name: "the Windows layout", files: map[string]string{"env/pyvenv.cfg": venvMarker}, links: []string{"env/Scripts/python.exe", "env/Scripts/pythonw.exe", "env/Scripts/pip.exe"}, want: Summary{Files: 2, VenvLinks: 2, OutOfRoot: 1}},
		{name: "a bin folder without a marker", files: map[string]string{"env/x.py": "x = 1\n"}, links: []string{"env/bin/python"}, want: Summary{Files: 2, OutOfRoot: 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// A token in the folder beside the marker is found whatever the
			// marker says.
			files := map[string]string{"env/lib/a.py": tok("0001") + "\n"}
			maps.Copy(files, c.files)
			root := writeTree(t, files)
			if c.marker != "" {
				if err := os.Symlink(filepath.Join(root, c.marker), filepath.Join(root, "env", "pyvenv.cfg")); err != nil {
					t.Fatal(err)
				}
			}
			linkOut(t, root, c.links...)
			found := []string{"test-token@env/lib/a.py:1"}
			switch c.sub {
			case "env":
				found = []string{"test-token@lib/a.py:1"}
			case "env/bin":
				found = nil
			}
			fs, sum := scan(t, testCfg, filepath.Join(root, filepath.FromSlash(c.sub)))
			if got := where(fs); !slices.Equal(got, found) {
				t.Errorf("found %v, want %v", got, found)
			}
			if sum != c.want {
				t.Errorf("summary %+v, want %+v", sum, c.want)
			}
		})
	}
}

func TestFindingsPerRulePerFileAreCapped(t *testing.T) {
	var b strings.Builder
	for _, n := range []string{"0001", "0002", "0003", "0004", "0005"} {
		b.WriteString(tok(n) + "\n")
	}
	root := writeTree(t, map[string]string{"a.txt": b.String(), "b.txt": b.String()})
	fs, sum := scan(t, Config{Rules: []byte(testRules), MaxPerRule: 2}, root)
	want := []string{"test-token@a.txt:1", "test-token@a.txt:2", "test-token@b.txt:1", "test-token@b.txt:2"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if sum.Capped != 6 {
		t.Errorf("capped = %d, want 6", sum.Capped)
	}
}

func TestKeywordsEntropyAndSecretGroup(t *testing.T) {
	rules := `
[[rules]]
id = "kw"
regex = '''kw_[a-z0-9]{12}'''
keywords = ["NEEDED"]

[[rules]]
id = "random"
regex = '''rnd_([a-z0-9]{12})'''
entropy = 3.0

[[rules]]
id = "second"
regex = '''sg_([a-z]+)_([a-z0-9]+)'''
secretGroup = 2

[[rules]]
id = "first-set"
regex = '''fs_(?:([a-z]+)|([0-9]+))_end'''
`
	root := writeTree(t, map[string]string{
		"no-keyword.txt": "kw_" + "fakefakefake\n",
		"keyword.txt":    "needed kw_" + "fakefakefake\n",
		"low.txt":        "rnd_" + "aaaaaaaaaaaa\n",
		"high.txt":       "rnd_" + "fake1q2w3e4r\n",
		"group.txt":      "sg_" + "label_fakevalue01\n",
		"first.txt":      "fs_" + "123456_end\n",
	})
	fs, _ := scan(t, Config{Rules: []byte(rules)}, root)
	want := []string{"first-set@first.txt:1", "kw@keyword.txt:1", "random@high.txt:1", "second@group.txt:1"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Fatalf("found %v, want %v", got, want)
	}
	ids := map[string]string{}
	for _, f := range fs {
		ids[f.Rule] = f.ID
	}
	// The value is the named group, else the first group that matched.
	if ids["second"] != idOf(t, "second", "group.txt", "fakevalue01") {
		t.Error("secretGroup 2 did not take the second group as the value")
	}
	if ids["first-set"] != idOf(t, "first-set", "first.txt", "123456") {
		t.Error("the first group that matched was not taken as the value")
	}
	if ids["kw"] != idOf(t, "kw", "keyword.txt", "kw_"+"fakefakefake") {
		t.Error("the whole match was not taken as the value of a rule with no group")
	}
}

func TestEntropy(t *testing.T) {
	cases := []struct {
		in   string
		want float64
	}{
		{"aaaa", 0}, {"ab", 1}, {"abcd", 2}, {"abcdefgh", 3},
	}
	for _, c := range cases {
		if got := entropy([]byte(c.in)); got != c.want {
			t.Errorf("entropy(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestPathRules(t *testing.T) {
	rules := `
[[rules]]
id = "cert-file"
path = '''\.p12$'''

[[rules]]
id = "env-only"
regex = '''tok_([a-z0-9]{12,})'''
path = '''\.env$'''
`
	root := writeTree(t, map[string]string{
		"keys/store.p12": "binary-ish but text",
		"a.env":          tok("0001"),
		"a.txt":          tok("0002"),
	})
	fs, _ := scan(t, Config{Rules: []byte(rules)}, root)
	want := []string{"cert-file@keys/store.p12:1", "env-only@a.env:1"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
}

func TestAllowlists(t *testing.T) {
	base := `
[[rules]]
id = "test-token"
regex = '''tok_([a-z0-9]{12,})'''

[[rules]]
id = "other"
regex = '''oth_([a-z0-9]{12,})'''
`
	files := map[string]string{
		"a.txt":      tok("0001") + " keepme\n" + tok("skip0002") + "\n" + "oth_" + "fakevalue0003\n",
		"test/b.txt": tok("0004") + "\n" + tok("dummy0005") + "\n",
	}
	cases := []struct {
		name, allow string
		want        []string
	}{
		{"none", "", []string{"other@a.txt:3", "test-token@a.txt:1", "test-token@a.txt:2", "test-token@test/b.txt:1", "test-token@test/b.txt:2"}},
		{"regex on the secret", "[[rules.allowlists]]\nregexes = ['^fakevalueskip']",
			[]string{"other@a.txt:3", "test-token@a.txt:1", "test-token@test/b.txt:1", "test-token@test/b.txt:2"}},
		{"regex on the match", "[[rules.allowlists]]\nregexTarget = 'match'\nregexes = ['^tok_fakevalue0001$']",
			[]string{"other@a.txt:3", "test-token@a.txt:2", "test-token@test/b.txt:1", "test-token@test/b.txt:2"}},
		{"regex on the line", "[[rules.allowlists]]\nregexTarget = 'line'\nregexes = ['keepme']",
			[]string{"other@a.txt:3", "test-token@a.txt:2", "test-token@test/b.txt:1", "test-token@test/b.txt:2"}},
		{"stopword", "[[rules.allowlists]]\nstopwords = ['DUMMY']",
			[]string{"other@a.txt:3", "test-token@a.txt:1", "test-token@a.txt:2", "test-token@test/b.txt:1"}},
		{"path", "[[rules.allowlists]]\npaths = ['^test/']",
			[]string{"other@a.txt:3", "test-token@a.txt:1", "test-token@a.txt:2"}},
		{"and needs every check", "[[rules.allowlists]]\ncondition = 'AND'\npaths = ['^test/']\nstopwords = ['dummy']",
			[]string{"other@a.txt:3", "test-token@a.txt:1", "test-token@a.txt:2", "test-token@test/b.txt:1"}},
		{"commit never holds", "[[rules.allowlists]]\ncommits = ['abc']",
			[]string{"other@a.txt:3", "test-token@a.txt:1", "test-token@a.txt:2", "test-token@test/b.txt:1", "test-token@test/b.txt:2"}},
		{"commit in and never holds", "[[rules.allowlists]]\ncondition = 'AND'\ncommits = ['abc']\npaths = ['^test/']",
			[]string{"other@a.txt:3", "test-token@a.txt:1", "test-token@a.txt:2", "test-token@test/b.txt:1", "test-token@test/b.txt:2"}},
		{"commit or path", "[[rules.allowlists]]\ncommits = ['abc']\npaths = ['^test/']",
			[]string{"other@a.txt:3", "test-token@a.txt:1", "test-token@a.txt:2"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// The allowlist belongs to the rule that comes before it.
			rules := strings.Replace(base, "\n[[rules]]\nid = \"other\"", "\n"+c.allow+"\n[[rules]]\nid = \"other\"", 1)
			fs, _ := scan(t, Config{Rules: []byte(rules)}, writeTree(t, files))
			if got := where(fs); !slices.Equal(got, c.want) {
				t.Errorf("found %v, want %v", got, c.want)
			}
		})
	}
}

func TestGlobalAllowlists(t *testing.T) {
	files := map[string]string{
		"vendor/x.txt": tok("0001"),
		"a.txt":        tok("dummy0002") + "\n" + "oth_" + "fakedummy0003\n",
	}
	rules := `
[allowlist]
paths = ['''^vendor/''']

[[allowlists]]
targetRules = ["other"]
stopwords = ["dummy"]

[[rules]]
id = "test-token"
regex = '''tok_([a-z0-9]{12,})'''

[[rules]]
id = "other"
regex = '''oth_([a-z0-9]{12,})'''
`
	fs, sum := scan(t, Config{Rules: []byte(rules)}, writeTree(t, files))
	want := []string{"test-token@a.txt:1"}
	if got := where(fs); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	// The whole file under vendor/ is a file let through by path; the match
	// the stopword drops is a single match let through. The two are counted
	// apart.
	if sum.AllowedFiles != 1 || sum.Allowed != 1 {
		t.Errorf("allowed_files = %d, allowed = %d; want 1 and 1", sum.AllowedFiles, sum.Allowed)
	}
}

func TestGitleaksIgnore(t *testing.T) {
	root := writeTree(t, map[string]string{
		"a.txt":     tok("0001") + "\n" + tok("0002") + "\n",
		"sub/b.txt": tok("0003"),
		".gitleaksignore": "# dropped by hand\n" +
			"a.txt:test-token:2\n" +
			"./sub/b.txt:test-token:1\n" +
			"0123abc:a.txt:test-token:1\n" +
			"not a fingerprint\n\n",
	})
	fs, sum := scan(t, Config{Rules: []byte(testRules), UseIgnoreFile: true}, root)
	if got, want := where(fs), []string{"test-token@a.txt:1"}; !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if sum.Ignored != 2 || sum.IgnoreOther != 2 {
		t.Errorf("ignored = %d, other lines = %d, want 2 and 2", sum.Ignored, sum.IgnoreOther)
	}
}

func TestGitleaksIgnoreThatIsNotAFileFails(t *testing.T) {
	root := writeTree(t, map[string]string{"a.txt": tok("0001"), "elsewhere": "a.txt:test-token:1\n"})
	if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(root, ignoreFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := New(Config{Rules: []byte(testRules), UseIgnoreFile: true}).Scan(context.Background(), root); err == nil {
		t.Error("a .gitleaksignore link was followed or skipped without an error")
	}
}

func TestScanErrors(t *testing.T) {
	file := writeTree(t, map[string]string{"a.txt": "x"})
	if _, _, err := New(testCfg).Scan(context.Background(), filepath.Join(file, "a.txt")); err != errRoot {
		t.Errorf("a file as root: error = %v, want %v", err, errRoot)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := New(testCfg).Scan(context.Background(), link); err != errRoot {
		t.Errorf("a link as root: error = %v, want %v", err, errRoot)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fs, _, err := New(testCfg).Scan(ctx, writeTree(t, map[string]string{"a.txt": tok("0001")}))
	if err == nil || fs != nil {
		t.Errorf("a canceled scan: error = %v, %d findings", err, len(fs))
	}
}

// A file that cannot be read fails the scan: skipping it could hide a
// secret.
func TestUnreadableFileFails(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file modes do not stop this user from reading")
	}
	root := writeTree(t, map[string]string{"a.txt": tok("0001"), "b.txt": "x"})
	if err := os.Chmod(filepath.Join(root, "b.txt"), 0o000); err != nil {
		t.Fatal(err)
	}
	fs, _, err := New(testCfg).Scan(context.Background(), root)
	if err != errRead || fs != nil {
		t.Errorf("error = %v, %d findings, want %v and none", err, len(fs), errRead)
	}
}

func TestZeroEngineFails(t *testing.T) {
	var e Engine
	if _, _, err := e.Scan(context.Background(), t.TempDir()); err == nil {
		t.Error("an engine not made by New scanned")
	}
}

// The .gitleaksignore file is written by whoever wrote the change being
// scanned, so it is read only when the caller asks for it.
func TestIgnoreFileIsOffByDefault(t *testing.T) {
	root := writeTree(t, map[string]string{
		"a.txt":           tok("0001"),
		".gitleaksignore": "a.txt:test-token:1\n",
	})
	fs, sum := scan(t, testCfg, root)
	if got, want := where(fs), []string{"test-token@a.txt:1"}; !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if sum.Ignored != 0 {
		t.Errorf("ignored = %d, want 0", sum.Ignored)
	}
}

// Matches that the entropy or an allowlist drops do not use up the cap:
// many decoys in front of a real value do not hide it.
func TestDecoysDoNotHideASecret(t *testing.T) {
	rules := `
[[rules]]
id = "random"
regex = '''rnd_([a-z0-9]{12})'''
entropy = 3.0
`
	var b strings.Builder
	for range 1500 {
		b.WriteString("rnd_" + "aaaaaaaaaaaa\n")
	}
	b.WriteString("rnd_" + "fake1q2w3e4r\n")
	fs, _ := scan(t, Config{Rules: []byte(rules)}, writeTree(t, map[string]string{"a.txt": b.String()}))
	if got, want := where(fs), []string{"random@a.txt:1501"}; !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
}

// A file with more matches of one rule than the engine looks at fails the
// scan: what it did not look at may hold a secret.
func TestTooManyMatchesFailTheScan(t *testing.T) {
	rules := "[[rules]]\nid = \"d\"\nregex = 'dq'\n"
	root := writeTree(t, map[string]string{"a.txt": strings.Repeat("dq ", maxMatches+1)})
	fs, _, err := New(Config{Rules: []byte(rules)}).Scan(context.Background(), root)
	if err != errMatches || fs != nil {
		t.Errorf("error = %v, %d findings, want %v and none", err, len(fs), errMatches)
	}
}
