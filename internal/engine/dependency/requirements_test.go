package dependency

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// tree is a set of files, named by their path below the scan root, that a
// reader may ask for beside the one it reads. It records what was asked.
type tree struct {
	files map[string]string
	asked []string
}

func (tr *tree) read(rel string, s *Summary) ([]byte, bool) {
	tr.asked = append(tr.asked, rel)
	src, ok := tr.files[rel]
	return []byte(src), ok
}

const fakeRequirements = `# a comment
fake-a==1.2.3
Fake_B[extra1,extra2]==2.0.0rc1 ; python_version >= "3.8"   # a comment after
fake-c==3.1 \
    --hash=sha256:abcdef \
    --hash=sha256:012345
fake-d>=1.0
fake-e
fake-f~=1.4
fake-g==1.*
fake-h===1.0.0
fake-i==1.0,!=1.0.1
fake-j == 1.0.0+local.1
fake-k (==4.5)
fake_l.m==6.0
-e .
-e git+https://git.example.invalid/n.git#egg=fake-n
fake-o @ https://files.example.invalid/o-1.0.tar.gz
git+https://git.example.invalid/p.git#egg=fake-p
./local/q
https://files.example.invalid/r-1.0-py3-none-any.whl
--index-url https://pypi.example.invalid/simple
--extra-index-url=https://pypi.example.invalid/simple
--trusted-host pypi.example.invalid
-c constraints.txt
`

func reqPkgs(t *testing.T, src string, files map[string]string) ([]string, Summary, *tree) {
	t.Helper()
	tr := &tree{files: files}
	var s Summary
	pkgs := requirementsPackages([]byte(src), "requirements.txt", newSiblings(tr.read), &s)
	got := names(pkgs)
	slices.Sort(got)
	return got, s, tr
}

func TestRequirementsTxt(t *testing.T) {
	want := []string{
		"fake-a@1.2.3", "fake-b@2.0.0rc1", "fake-c@3.1", "fake-h@1.0.0", "fake-i@1.0", "fake-j@1.0.0+local.1",
		"fake-k@4.5", "fake-l-m@6.0",
	}
	got, s, _ := reqPkgs(t, fakeRequirements, nil)
	if !slices.Equal(got, want) {
		t.Errorf("packages = %v\nwant %v", got, want)
	}
	// Not pinned: d (>=), e (none), f (~=), g (a wildcard); and the
	// constraints file, which is not there, so the files its -r would add are
	// not known. Not from the index: -e twice, a direct reference, a VCS URL,
	// a path and a file URL.
	if s.Unresolved != 5 || s.NotRegistry != 6 {
		t.Errorf("unresolved %d, not_registry %d; want 5 and 6", s.Unresolved, s.NotRegistry)
	}
	var s2 Summary
	pkgs := requirementsPackages([]byte("Fake_B[x]==2.0.0rc1\n"), "sub/requirements.txt", nil, &s2)
	if len(pkgs) != 1 || pkgs[0] != (Package{Ecosystem: ecosystemPyPI, Name: "fake-b", Version: "2.0.0rc1", PURL: "pkg:pypi/fake-b@2.0.0rc1", File: "sub/requirements.txt"}) {
		t.Errorf("package = %+v", pkgs)
	}
}

func TestRequirementsLinesAndForms(t *testing.T) {
	for name, c := range map[string]struct {
		src  string
		want []string
		unr  int
	}{
		"empty":                             {"", nil, 0},
		"only comments":                     {"# a\n   # b\n\n", nil, 0},
		"a BOM":                             {"\ufefffake-a==1.0\n", []string{"fake-a@1.0"}, 0},
		"CRLF":                              {"fake-a==1.0\r\nfake-b==2.0\r\n", []string{"fake-a@1.0", "fake-b@2.0"}, 0},
		"no end of line":                    {"fake-a==1.0", []string{"fake-a@1.0"}, 0},
		"tabs and spaces":                   {"\tfake-a\t==\t1.0  \n", []string{"fake-a@1.0"}, 0},
		"a marker, no space":                {"fake-a==1.0;python_version<'3'\n", []string{"fake-a@1.0"}, 0},
		"a marker with a ;":                 {"fake-a==1.0 ; extra == 'x;y'\n", []string{"fake-a@1.0"}, 0},
		"a hash after":                      {"fake-a==1.0 --hash=sha256:abc\n", []string{"fake-a@1.0"}, 0},
		"a continuation":                    {"fake-a\\\n==1.0\n", []string{"fake-a@1.0"}, 0},
		"a backslash at both ends":          {"\\fake-a==1.0 \\\n--hash=sha256:abc\n", []string{"fake-a@1.0"}, 0},
		"a comment line in a continuation":  {"fake-a==1.0 \\\n# between\nfake-b==2.0\n", []string{"fake-a@1.0", "fake-b@2.0"}, 0},
		"a # in a URL":                      {"git+https://git.example.invalid/x.git#egg=fake-x\n", nil, 0},
		"the last line ends in a backslash": {"fake-a==1.0 \\", []string{"fake-a@1.0"}, 0},
		"a pin and a range":                 {"fake-a>=1.0,==1.2.3\n", []string{"fake-a@1.2.3"}, 0},
		"a wildcard and a pin":              {"fake-a==1.*,==1.2.3\n", []string{"fake-a@1.2.3"}, 0},
		"two pins":                          {"fake-a==1.0,==2.0\n", nil, 1},
		"the same pin twice":                {"fake-a==1.0,===1.0\n", []string{"fake-a@1.0"}, 0},
		"an epoch":                          {"fake-a==1!2.0\n", []string{"fake-a@1!2.0"}, 0},
		"a version out of shape":            {"fake-a==1.0\x1b[31m\nfake-b==not-a-version\nfake-c==${VERSION}\nfake-d==\n", nil, 4},
		"a name out of shape":               {"fake a==1.0\nfake-a_==1.0\n-a==1.0\n", nil, 3},
		"prose":                             {"this file lists the requirements\n", nil, 1},
		"an unknown option":                 {"--bogus-option x\n-z\n", nil, 2},
		"a clause not understood":           {"fake-a=1.0\nfake-b==1.0,>>2\n", nil, 2},
		"an index, a link":                  {"-i https://pypi.example.invalid/simple\n-f https://files.example.invalid/\n--no-index\n--pre\n--prefer-binary\n--only-binary :all:\n--no-binary fake\n--require-hashes\n--use-feature fast-deps\n", nil, 0},
		"a very long line":                  {"fake-a==" + strings.Repeat("1", maxReqLine) + "\n", nil, 1},
		"a marker only":                     {"; python_version < '3'\n  ;\n", nil, 2},
		"a NUL":                             {"fake-a==1.0\x00\n", nil, 1},
		"a name only, with extras":          {"fake-a[x]\n", nil, 1},
		"parentheses":                       {"fake-a(>=1.0)\n", nil, 1},
		"the name in a case":                {"FAKE.A--B__C==1.0\n", []string{"fake-a-b-c@1.0"}, 0},
	} {
		got, s, _ := reqPkgs(t, c.src, nil)
		if !slices.Equal(got, c.want) || s.Unresolved != c.unr {
			t.Errorf("%s: %v, %d unresolved; want %v, %d", name, got, s.Unresolved, c.want, c.unr)
		}
	}
}

func TestRequirementsIncludes(t *testing.T) {
	files := map[string]string{
		"base.txt":        "fake-base==1.0\n-r deeper/more.txt\n",
		"deeper/more.txt": "fake-more==2.0\n-r ../base.txt\n-r ../other/up.txt\n",
		"other/up.txt":    "fake-up==3.0\n",
		"c.txt":           "fake-c==9.9\n",
		"bad.txt":         "fake-bad==1.0\xff\n",
	}
	src := "fake-top==0.1\n-r base.txt\n--requirement=base.txt\n-rbase.txt\n--requirement other/up.txt\n"
	got, s, tr := reqPkgs(t, src, files)
	want := []string{"fake-base@1.0", "fake-more@2.0", "fake-top@0.1", "fake-up@3.0"}
	if !slices.Equal(got, want) || s.Unresolved != 0 {
		t.Errorf("packages = %v, %d unresolved; want %v", got, s.Unresolved, want)
	}
	// Each file is read once, however many times it is named, and the ones
	// that were not named are not asked for.
	slices.Sort(tr.asked)
	if wantAsked := []string{"base.txt", "deeper/more.txt", "other/up.txt"}; !slices.Equal(tr.asked, wantAsked) {
		t.Errorf("asked for %v, want %v", tr.asked, wantAsked)
	}
	// The package is the file's own, so a finding names the file it is in.
	var s2 Summary
	tr2 := &tree{files: map[string]string{"sub/other/up.txt": "fake-up==3.0\n"}}
	pkgs := requirementsPackages([]byte("-r other/up.txt\n"), "sub/requirements.txt", newSiblings(tr2.read), &s2)
	if len(pkgs) != 1 || pkgs[0].File != "sub/other/up.txt" || !slices.Equal(tr2.asked, []string{"sub/other/up.txt"}) {
		t.Errorf("packages %+v, asked %v", pkgs, tr2.asked)
	}
}

// An include that leaves the scan root, or cannot be followed, is not read
// and is counted, so the scan is not taken for clean.
func TestRequirementsIncludesThatAreNotFollowed(t *testing.T) {
	files := map[string]string{"base.txt": "fake-base==1.0\n", "bad.txt": "fake-bad==1.0\xff\n", "etc/passwd": "root"}
	for name, src := range map[string]string{
		"above the root":        "-r ../base.txt\n",
		"far above the root":    "-r ../../../../etc/passwd\n",
		"above, by a folder":    "-r a/../../base.txt\n",
		"absolute":              "-r /etc/passwd\n",
		"absolute, in the root": "-r /base.txt\n",
		"a Windows drive":       "-r C:\\base.txt\n",
		"a backslash":           "-r sub\\base.txt\n",
		"a URL":                 "-r https://files.example.invalid/base.txt\n",
		"a file URL":            "-r file:///etc/passwd\n",
		"a home folder":         "-r ~/base.txt\n",
		"a variable":            "-r ${HOME}/base.txt\n",
		"missing":               "-r missing.txt\n",
		"no name":               "-r\n",
		"a folder":              "-r etc\n",
		"not UTF-8":             "-r bad.txt\n",
	} {
		got, s, tr := reqPkgs(t, src, files)
		if len(got) != 0 || s.Unresolved != 1 {
			t.Errorf("%s: %v, %d unresolved", name, got, s.Unresolved)
		}
		for _, a := range tr.asked {
			if strings.HasPrefix(a, "../") || strings.HasPrefix(a, "/") || strings.Contains(a, "\\") || strings.Contains(a, ":") || strings.Contains(a, "${") {
				t.Errorf("%s: asked for %q", name, a)
			}
		}
		if name == "not UTF-8" && s.Unsupported != 1 {
			t.Errorf("%s: unsupported %d", name, s.Unsupported)
		}
	}
}

func TestRequirementsIncludeLimits(t *testing.T) {
	// A chain of files, each naming the next.
	chain := map[string]string{}
	for i := range 30 {
		chain[fmt.Sprintf("c%d.txt", i)] = fmt.Sprintf("fake-c%d==1.0\n-r c%d.txt\n", i, i+1)
	}
	got, s, _ := reqPkgs(t, "-r c0.txt\n", chain)
	if len(got) != maxReqDepth || s.Unresolved != 1 {
		t.Errorf("a chain: %d packages, %d unresolved; want %d and 1", len(got), s.Unresolved, maxReqDepth)
	}
	// A file that names many files.
	wide := map[string]string{}
	var b strings.Builder
	for i := range 3 * maxReqInclude {
		wide[fmt.Sprintf("w%d.txt", i)] = fmt.Sprintf("fake-w%d==1.0\n", i)
		fmt.Fprintf(&b, "-r w%d.txt\n", i)
	}
	got, s, tr := reqPkgs(t, b.String(), wide)
	if len(tr.asked) != maxReqInclude || len(got) != maxReqInclude || s.Unresolved != 2*maxReqInclude {
		t.Errorf("a wide file: %d asked, %d packages, %d unresolved; want %d, %d and %d", len(tr.asked), len(got), s.Unresolved, maxReqInclude, maxReqInclude, 2*maxReqInclude)
	}
}

func FuzzRequirementsPackages(f *testing.F) {
	f.Add([]byte(fakeRequirements))
	f.Add([]byte("-r a.txt\nfake==1.0 \\\n --hash=sha256:x\n"))
	f.Fuzz(func(t *testing.T, src []byte) {
		tr := &tree{files: map[string]string{"a.txt": string(src), "b/a.txt": "-r ../a.txt\n"}}
		var s Summary
		for _, p := range requirementsPackages(src, "requirements.txt", newSiblings(tr.read), &s) {
			if _, err := parseVersionIn(ecosystemPyPI, p.Version); err != nil || p.Name != normalizeName(ecosystemPyPI, p.Name) ||
				p.Name == "" || !strings.HasPrefix(p.PURL, "pkg:pypi/") || p.Ecosystem != ecosystemPyPI {
				t.Fatalf("out of shape: %+v", p)
			}
		}
		for _, a := range tr.asked {
			if a == ".." || strings.HasPrefix(a, "../") || strings.HasPrefix(a, "/") || strings.Contains(a, "\\") {
				t.Fatalf("asked for %q", a)
			}
		}
	})
}

// pip splits a file into lines with Python's str.splitlines, which breaks a
// line at more than "\n" (pip/_internal/req/req_file.py, preprocess). Each
// break hides the requirement after it from a reader that splits on "\n"
// alone, after a comment, an option or a marker.
func TestRequirementsLineBreaksOfPython(t *testing.T) {
	for _, brk := range []string{"\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\u0085", "\u2028", "\u2029"} {
		for _, src := range []string{
			"# pinned" + brk + "fake-py==1.0\n",
			"fake-ok==2.0 --hash=sha256:abc" + brk + "fake-py==1.0",
			"fake-ok==2.0 ; python_version>'3'" + brk + "fake-py==1.0",
			"fake-ok==2.0 # note" + brk + "fake-py==1.0",
		} {
			got, s, _ := reqPkgs(t, src, nil)
			if !slices.Contains(got, "fake-py@1.0") || s.Unresolved != 0 {
				t.Errorf("%q: %v, %d unresolved; want fake-py@1.0 and 0", src, got, s.Unresolved)
			}
		}
	}
	// \x1f is white space to Python, not a line break: it is stripped from
	// the ends of a line and starts a comment, as a space does.
	for src, want := range map[string][]string{
		"\x1ffake-py==1.0\x1f\n":                 {"fake-py@1.0"},
		"fake-py==1.0\x1f# fake-no==2.0\n":       {"fake-py@1.0"},
		"fake-py==1.0\u00a0# x\n":                {"fake-py@1.0"},
		"\u3000# fake-no==2.0\\\nfake-py==1.0\n": {"fake-py@1.0"},
	} {
		got, s, _ := reqPkgs(t, src, nil)
		if !slices.Equal(got, want) || s.Unresolved != 0 {
			t.Errorf("%q: %v, %d unresolved; want %v", src, got, s.Unresolved, want)
		}
	}
}

// pip reads the options of a line with shlex and optparse: every option of
// the line counts, a long option may be cut short, and the requirement ends
// at the first word that starts with "-", words being split by a space only.
func TestRequirementsOptionsAsPipReadsThem(t *testing.T) {
	files := map[string]string{"base.txt": "fake-base==1.0\n", "more.txt": "fake-more==2.0\n", "con.txt": "fake-con==3.0\n-r base.txt\n"}
	for name, c := range map[string]struct {
		src  string
		want []string
		unr  int
	}{
		"-r after another option":            {"--pre -r base.txt\n", []string{"fake-base@1.0"}, 0},
		"-r after an option with a value":    {"--index-url https://pypi.example.invalid/simple -r base.txt\n", []string{"fake-base@1.0"}, 0},
		"a cut long option":                  {"--requirem base.txt\n--requirement=more.txt\n", []string{"fake-base@1.0", "fake-more@2.0"}, 0},
		"an ambiguous long option":           {"--req base.txt\n", nil, 1},
		"a quoted file":                      {"-r 'base.txt'\n-r \"more.txt\"\n", []string{"fake-base@1.0", "fake-more@2.0"}, 0},
		"an open quote":                      {"-r 'base.txt\n", nil, 1},
		"only the first -r of a line":        {"-r base.txt -r more.txt\n", []string{"fake-base@1.0"}, 0},
		"-r before -c on one line":           {"-c con.txt -r more.txt\n", []string{"fake-more@2.0"}, 0},
		"a -r in a constraints file":         {"-c con.txt\n", []string{"fake-base@1.0"}, 0},
		"a constraint, then a requirement":   {"-c base.txt\n-r base.txt\n", []string{"fake-base@1.0"}, 0},
		"a -r on a requirement line":         {"fake-a==1.0 -r base.txt\n", []string{"fake-a@1.0"}, 0},
		"an option pip does not know":        {"fake-a==1.0 --bogus\n", nil, 1},
		"an option without its value":        {"fake-a==1.0 --hash\n", nil, 1},
		"a value given to a flag":            {"--pre=yes\n", nil, 1},
		"a single dash ends the requirement": {"fake-a==1.0 -C x=y\n", []string{"fake-a@1.0"}, 0},
		"an editable on a requirement line":  {"fake-a==1.0 -e ./x\n", nil, 0},
		"a tab is not a space to pip":        {"fake-a==1.0\t--hash=sha256:abc\n", nil, 1},
		"-- ends the options":                {"--pre -- -r base.txt\n", nil, 0},
		"-- at the end of a line":            {"fake-a==1.0 --\n", []string{"fake-a@1.0"}, 0},
	} {
		got, s, _ := reqPkgs(t, c.src, files)
		if !slices.Equal(got, c.want) || s.Unresolved != c.unr {
			t.Errorf("%s: %v, %d unresolved; want %v, %d", name, got, s.Unresolved, c.want, c.unr)
		}
	}
}

// pip replaces ${NAME} by the variable of the machine that installs
// (expand_env_variables): what the line then says is not in the file.
func TestRequirementsEnvironmentVariables(t *testing.T) {
	for name, c := range map[string]struct {
		src  string
		want []string
		unr  int
	}{
		"a whole requirement":          {"${FAKE_REQ}\n", nil, 1},
		"in the marker":                {"fake-a==1.0 ; ${FAKE_MARKER}\n", nil, 1},
		"in a comment":                 {"fake-a==1.0 # ${FAKE}\n", []string{"fake-a@1.0"}, 0},
		"lower case is not a variable": {"fake-a==1.0 ; extra == '${lower}'\n", []string{"fake-a@1.0"}, 0},
		"in an index address":          {"--index-url https://${FAKE_TOKEN}@pypi.example.invalid/simple\nfake-a==1.0\n", []string{"fake-a@1.0"}, 0},
	} {
		got, s, _ := reqPkgs(t, c.src, nil)
		if !slices.Equal(got, c.want) || s.Unresolved != c.unr {
			t.Errorf("%s: %v, %d unresolved; want %v, %d", name, got, s.Unresolved, c.want, c.unr)
		}
	}
}

// pip decodes a file by its byte order mark, then by a PEP 263 line in the
// first two lines, then as UTF-8 (_decode_req_file). A file in another
// encoding is not read.
func TestRequirementsEncodings(t *testing.T) {
	for name, c := range map[string]struct {
		src         string
		want        []string
		unsupported int
	}{
		"UTF-8 by its name":        {"# -*- coding: utf-8 -*-\nfake-a==1.0\n", []string{"fake-a@1.0"}, 0},
		"UTF-8, another spelling":  {"#!x\n# vim: set fileencoding=UTF8 :\nfake-a==1.0\n", []string{"fake-a@1.0"}, 0},
		"ASCII with ASCII text":    {"# coding: us-ascii\nfake-a==1.0\n", []string{"fake-a@1.0"}, 0},
		"ASCII with other bytes":   {"# coding: ascii\nfake-a==1.0 # \u00e9\n", nil, 1},
		"Latin-1":                  {"# coding: latin-1\nfake-a==1.0\n", nil, 1},
		"UTF-7":                    {"# coding=utf-7\nfake-a==1.0\n", nil, 1},
		"a name on the third line": {"#\n#\n# coding: utf-7\nfake-a==1.0\n", []string{"fake-a@1.0"}, 0},
		"a name not in a comment":  {"fake-a==1.0 # coding: utf-7\n", []string{"fake-a@1.0"}, 0},
		"a BOM wins over the name": {"\ufeff# coding: utf-7\nfake-a==1.0\n", []string{"fake-a@1.0"}, 0},
	} {
		got, s, _ := reqPkgs(t, c.src, nil)
		if !slices.Equal(got, c.want) || s.Unsupported != c.unsupported {
			t.Errorf("%s: %v, %d unsupported; want %v, %d", name, got, s.Unsupported, c.want, c.unsupported)
		}
	}
}
