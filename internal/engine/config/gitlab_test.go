package config

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// glRules scans one .gitlab-ci.yml and returns "rule:line" of its findings.
func glRules(t *testing.T, src string) []string {
	t.Helper()
	root := t.TempDir()
	write(t, root, glMainFile, src)
	return glScanRules(t, root)
}

func glScanRules(t *testing.T, root string) []string {
	t.Helper()
	fs, _ := scanOK(t, NewWorkflow(Config{}), root)
	out := []string{}
	for _, f := range fs {
		for _, l := range f.Locations {
			out = append(out, fmt.Sprintf("%s:%d", strings.TrimPrefix(f.Rule, "gitlab-"), l.Line))
		}
	}
	slices.Sort(out)
	return out
}

func wantRules(t *testing.T, got []string, want ...string) {
	t.Helper()
	slices.Sort(want)
	if want == nil {
		want = []string{}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findings %q, want %q", got, want)
	}
}

// What Ruby's YAML makes of these was checked with Psych.
func TestGitLabYAML(t *testing.T) {
	for _, tc := range []struct{ name, src, job, key, want string }{
		{"a merge key replaces keys before it", "a: &a {x: one}\nb:\n  x: two\n  <<: *a\n", "b", "x", "one"},
		{"and not keys after it", "a: &a {x: one}\nb:\n  <<: *a\n  x: two\n", "b", "x", "two"},
		{"the first of a list wins", "a: &a {x: one}\nd: &d {x: two}\nb:\n  <<: [*a, *d]\n", "b", "x", "one"},
		{"the second of a list is there", "a: &a {x: one}\nd: &d {z: two}\nb:\n  <<: [*a, *d]\n", "b", "z", "two"},
		{"two merge keys", "a: &a {x: one}\nd: &d {z: two}\nb:\n  <<: *a\n  <<: *d\n", "b", "x", "one"},
		{"the last of a key given twice", "b:\n  x: one\n  x: two\n", "b", "x", "two"},
		{"spec first", "spec:\n  inputs: {}\n---\nb:\n  x: one\n", "b", "x", "one"},
		{"an empty document after it", "b:\n  x: one\n---\n", "b", "x", "one"},
		{"colour codes", "b:\n  x: one\n  script:\n    - echo \"" + strings.Repeat(`\e[32m`, 300) + "\"\n", "b", "x", "one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, err := parseGitLab([]byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := n.get(tc.job).get(tc.key).str(); got != tc.want {
				t.Errorf("%s.%s = %q, want %q", tc.job, tc.key, got, tc.want)
			}
		})
	}
	var big strings.Builder
	big.WriteString("a: &a {x: one}\nb:\n")
	for i := range maxEnvKeys + 1 {
		fmt.Fprintf(&big, "  k%d: v\n", i)
	}
	big.WriteString("  k0: w\n")
	for name, src := range map[string]string{
		"another tag":                "b:\n  x: !include y\n",
		"another tag on a list":      "b:\n  x: !other [a, b]\n",
		"very deep":                  "b: " + strings.Repeat("[", 500_000) + "\n",
		"very deep list":             strings.Repeat("- ", 200_000) + "a\n",
		"a reference to no list":     "b:\n  x: !reference y\n",
		"a merge of text":            "b:\n  <<: text\n",
		"two pipelines":              "a: {x: one}\n---\nb: {x: one}\n",
		"many documents":             strings.Repeat("---\n", 50) + "a: {x: one}\n",
		"a list":                     "- a\n",
		"text":                       "a\n",
		"deep":                       "b: " + strings.Repeat("[", 100) + strings.Repeat("]", 100) + "\n",
		"a NUL byte":                 "b: \"\x00\"\n",
		"a large mapping, key again": big.String(),
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			if _, err := parseGitLab([]byte(src)); err == nil {
				t.Error("parsed")
			}
		})
	}
	// None of this is let through for GitHub.
	for _, src := range []string{"a: &a {x: one}\nb:\n  <<: *a\n", "b: !reference [a, x]\n", "b: {x: one, x: two}\n"} {
		if _, err := parseYAML([]byte(src)); err == nil {
			t.Errorf("parseYAML took %q", src)
		}
	}
}

func TestGitLabMergeBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString("a0: &a0 {k: [" + strings.Repeat("x, ", 100) + "x]}\n")
	for i := 1; i < 40; i++ {
		fmt.Fprintf(&b, "a%d: &a%d\n  p: {<<: *a%d}\n  q: {<<: *a%d}\n", i, i, i-1, i-1)
	}
	if _, err := parseGitLab([]byte(b.String())); err == nil {
		t.Error("merge keys that double forty times were taken")
	}
}

const pin = "@sha256:0000000000000000000000000000000000000000000000000000000000000000"

func TestGitLabChecks(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"pinned", "a:\n  image: alpine:3" + pin + "\n  script: [make]\n", nil},
		{"tag", "a:\n  image: alpine:3\n", []string{"image-without-digest:2"}},
		{"no tag", "a:\n  image: registry.test:5000/alpine\n", []string{"unpinned-image:2"}},
		{"latest", "a:\n  image:\n    name: alpine:latest\n", []string{"unpinned-image:3"}},
		{"unknown name, latest", "a:\n  image: $MINE:latest\n", []string{"unpinned-image:2"}},
		{"unknown image", "a:\n  image: $MINE\n", nil},
		{"a variable called image", "variables:\n  image: alpine\n", nil},
		{"script of an alias", ".a: &a\n  script: [env]\nb:\n  <<: *a\n", []string{"prints-all-variables:2"}},
		{"a script line that goes on", "a:\n  script:\n    - |\n      curl -s https://x.test \\\n        | bash\n", []string{"pipe-to-shell:3"}},
		{"words as a password", "variables:\n  DB_PASSWORD: some-fake-words\n", []string{"secret-variable:2"}},
		{"unknown tag", "a:\n  image: alpine:$MINE\n", nil},
		{"fixed variable", "variables:\n  V: latest\na:\n  image: alpine:$V\n", []string{"unpinned-image:4"}},
		{"variable with a description", "variables:\n  V: {value: latest, description: x}\na:\n  image: alpine:$V\n", []string{"unpinned-image:4"}},
		{"top and default", "image: alpine\ndefault:\n  image: debian\n", []string{"unpinned-image:1", "unpinned-image:3"}},
		{"hidden job", ".a:\n  image: alpine\n", []string{"unpinned-image:2"}},
		{"alias reported once", ".a: &a\n  image: alpine\nb:\n  <<: *a\nc:\n  <<: *a\n", []string{"unpinned-image:2"}},
		{"service", "a:\n  services: [redis, {name: postgres}]\n", []string{"unpinned-image:2", "unpinned-image:2"}},
		{"dind", "a:\n  services:\n    - docker:27-dind" + pin + "\n", []string{"docker-in-docker:3"}},
		{"dind of another registry", "a:\n  services:\n    - name: r.test/x/docker:dind" + pin + "\n", []string{"docker-in-docker:3"}},
		{"docker image is no dind", "a:\n  image: docker:27-dind" + pin + "\n", nil},
		{"privileged", "a:\n  script:\n    - docker run --rm --privileged x\n", []string{"privileged-container:3"}},
		{"privileged off", "a:\n  script:\n    - docker run --privileged=false x\n    - echo --privileged\n", nil},
		{"socket in a script", "a:\n  script:\n    - docker run -v /var/run/docker.sock:/var/run/docker.sock x\n", []string{"docker-socket:3"}},
		{"socket in a variable", "variables:\n  DOCKER_HOST: unix:///var/run/docker.sock\n", []string{"docker-socket:2"}},
		{"pipe to shell", "a:\n  before_script:\n    - curl -s https://x.test/i | bash\n", []string{"pipe-to-shell:3"}},
		{"nested script", "a:\n  after_script:\n    - [echo hi, 'wget -qO- https://x.test | sh']\n", []string{"pipe-to-shell:3"}},
		{"top script", "before_script:\n  - env\n", []string{"prints-all-variables:2"}},
		{"debug trace", "variables:\n  CI_DEBUG_TRACE: \"true\"\n", []string{"debug-trace:2"}},
		{"debug trace off", "variables:\n  CI_DEBUG_TRACE: \"false\"\n", nil},
		{"rules variables", "a:\n  rules:\n    - if: $X\n      variables:\n        CI_DEBUG_TRACE: \"true\"\n", []string{"debug-trace:5"}},
		{"secret", "variables:\n  DB_PASSWORD: fake-value-1\n", []string{"secret-variable:2"}},
		{"secret in a job", "a:\n  variables:\n    API_TOKEN: {value: fake-value-1}\n", []string{"secret-variable:3"}},
		{"no secrets", "variables:\n  DB_PASSWORD: $OTHER\n  TOKEN_TTL: 1h\n  USE_TOKEN: \"true\"\n  MAX_TOKENS: 100\n  API_TOKEN: \"\"\n  SECRET_DEV_API: name-of-secret\n  TOKEN_URL: https://x.test\n", nil},
		{"SECRET_ with a value", "variables:\n  SECRET_DEV_API: fAke-Value1\n", []string{"secret-variable:2"}},
		{"a job called as a key of another file", "cache:\n  script: env\npages:\n  script: env\n", []string{"prints-all-variables:4"}},
		{"remote", "include: https://x.test/a.yml\n", []string{"remote-include:1"}},
		{"remote in a list", "include:\n  - remote: https://x.test/a.yml\n", []string{"remote-include:2"}},
		{"remote with a checksum", "include:\n  - remote: https://x.test/a.yml\n    integrity: sha256-x\n", nil},
		{"project and component", "include:\n  - project: g/p\n    file: /a.yml\n  - component: x.test/c@1\n", []string{"include-not-read:2", "include-not-read:4"}},
		{"template", "include:\n  - template: Auto-DevOps.gitlab-ci.yml\n", nil},
		{"trigger", "a:\n  trigger:\n    include:\n      - project: g/p\n        file: /a.yml\n", []string{"include-not-read:4"}},
	} {
		t.Run(tc.name, func(t *testing.T) { wantRules(t, glRules(t, tc.src), tc.want...) })
	}
}

func TestGitLabSecretValueNotShown(t *testing.T) {
	root := t.TempDir()
	write(t, root, glMainFile, "variables:\n  DB_PASSWORD: fake-value-1\n")
	fs, _ := scanOK(t, NewWorkflow(Config{}), root)
	if s := fmt.Sprintf("%+v", fs); len(fs) != 1 || strings.Contains(s, "fake-value-1") {
		t.Errorf("findings %s", s)
	}
}

func TestPrinted(t *testing.T) {
	for _, tc := range []struct {
		script string
		names  []string
		all    bool
	}{
		{`echo $DB_PASSWORD`, []string{"DB_PASSWORD"}, false},
		{`echo "pass: ${DB_PASSWORD}"`, []string{"DB_PASSWORD"}, false},
		{`make && echo "$API_TOKEN" >&2`, []string{"API_TOKEN"}, false},
		{`echo "$API_TOKEN" > /dev/stderr`, []string{"API_TOKEN"}, false},
		{`echo $API_TOKEN 2>/dev/null`, []string{"API_TOKEN"}, false},
		{`if true; then echo ${API_TOKEN:0:4}; fi`, []string{"API_TOKEN"}, false},
		{`printf '%s\n' "$API_TOKEN"`, []string{"API_TOKEN"}, false},
		{`printenv API_TOKEN HOME`, []string{"API_TOKEN"}, false},
		{`cat .env`, []string{".env"}, false},
		{`cat app/.env.production`, []string{".env"}, false},
		{`echo "$API_TOKEN" | cat`, []string{"API_TOKEN"}, false},
		{`env`, nil, true},
		{`env | sort`, nil, true},
		{`export -p`, nil, true},
		{`sudo printenv; make`, nil, true},

		{`echo '$DB_PASSWORD'`, nil, false},
		{`echo \$DB_PASSWORD`, nil, false},
		{`echo "\$DB_PASSWORD"`, nil, false},
		{`echo "$API_TOKEN" | docker login -u x --password-stdin r.test`, nil, false},
		{`echo "$SSH_PRIVATE_KEY" > ~/.ssh/id`, nil, false},
		{`echo "$SSH_PRIVATE_KEY" >> f`, nil, false},
		{`echo "$SSH_PRIVATE_KEY" &> f`, nil, false},
		{`echo "$API_TOKEN" | sort > f`, nil, false},
		{`echo ${#API_TOKEN}`, nil, false},
		{`echo ${API_TOKEN:+set}`, nil, false},
		{`echo $TOKEN_FILE $SECRET_NAME $HOME`, nil, false},
		{`ssh-add <(echo "$KEY")`, nil, false},
		{`env | grep CI_`, nil, false},
		{`env > all.txt`, nil, false},
		{`env FOO=1 make`, nil, false},
		{`set -e`, nil, false},
		{`export A=1`, nil, false},
		{`cat .env.example`, nil, false},
		{`cat README.env.md`, nil, false},
		{`cat .env | docker secret create x -`, nil, false},
	} {
		names, all := printed(tc.script)
		if !reflect.DeepEqual(names, tc.names) || all != tc.all {
			t.Errorf("%s: %q %v, want %q %v", tc.script, names, all, tc.names, tc.all)
		}
	}
}

func TestGitLabAnyBranch(t *testing.T) {
	const hit = "deploy-from-any-branch"
	for _, tc := range []struct {
		name, src string
		want      bool
	}{
		{"no rules", "deploy:\n  script: [x]\n", true},
		{"by stage", "ship:\n  stage: deploy-prod\n  script: [x]\n", true},
		{"by environment", "ship:\n  environment: prod\n", true},
		{"environment with a name", "ship:\n  environment: {name: prod}\n", true},
		{"environment that stops", "deploy_stop:\n  environment: {name: prod, action: stop}\n", false},
		{"not a deploy", "test:\n  script: [x]\n", false},
		{"a word with deploy in it", "deployable:\n  script: [x]\n", false},
		{"manual", "deploy:\n  when: manual\n", true},
		{"hidden", ".deploy:\n  script: [x]\n", false},
		{"rule on the branch", "deploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\"\n", false},
		{"rule on the default branch", "deploy:\n  rules:\n    - if: '\"main\" == $CI_COMMIT_BRANCH'\n", false},
		{"rule on a tag", "deploy:\n  rules:\n    - if: $CI_COMMIT_TAG\n", false},
		{"rule on a protected ref", "deploy:\n  rules:\n    - if: $CI_COMMIT_REF_PROTECTED == \"true\"\n", false},
		{"rule on the event", "deploy:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"push\"\n", true},
		{"rule that a branch exists", "deploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH\n", true},
		{"rule on files", "deploy:\n  rules:\n    - changes: [a]\n", true},
		{"rule on a variable of their own", "deploy:\n  rules:\n    - if: $DEPLOY == \"yes\"\n", false},
		{"only a branch", "deploy:\n  only: [main]\n", false},
		{"only refs", "deploy:\n  only: {refs: [main]}\n", false},
		{"only branches", "deploy:\n  only: [branches]\n", true},
		{"only changes", "deploy:\n  only: {changes: [a]}\n", true},
		{"only variables", "deploy:\n  only: {variables: [$X]}\n", false},
		{"only tags", "deploy:\n  only: [tags]\n", false},
		{"except one branch", "deploy:\n  except: [main]\n", true},
		{"except branches", "deploy:\n  except: [branches]\n", false},
		{"workflow rules", "workflow:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\"\ndeploy:\n  script: [x]\n", false},
		{"workflow rules on the event", "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"push\"\ndeploy:\n  script: [x]\n", true},
		{"extends", ".m:\n  only: [main]\ndeploy:\n  extends: .m\n", false},
		{"extends, the last wins", ".m:\n  only: [main]\n.b:\n  only: [branches]\ndeploy:\n  extends: [.m, .b]\n", true},
		{"extends without a branch", ".m:\n  image: $X\ndeploy:\n  extends: .m\n", true},
		{"extends a job that is not here", "deploy:\n  extends: .elsewhere\n", false},
		{"extends one that is not here too", ".m:\n  rules: [{changes: [a]}]\ndeploy:\n  extends: [.m, .elsewhere]\n", false},
		{"reference to a key in a key", ".m:\n  a: {b: [main]}\ndeploy:\n  only: !reference [.m, a, b]\n", false},
		{"extends itself", "deploy:\n  extends: deploy\n", false},
		{"reference", ".m:\n  rules:\n    - if: $CI_COMMIT_TAG\ndeploy:\n  rules:\n    - !reference [.m, rules]\n", false},
		{"reference to the whole", ".m:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"push\"\ndeploy:\n  rules: !reference [.m, rules]\n", true},
		{"reference that is not here", "deploy:\n  rules:\n    - !reference [.m, rules]\n", false},
		{"rules that name themselves", "deploy:\n  rules:\n    - !reference [deploy, rules]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Contains(strings.Join(glRules(t, tc.src), " "), hit)
			if got != tc.want {
				t.Errorf("reported %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGitLabIncludes(t *testing.T) {
	const image = "x:\n  image: alpine\n"
	scan := func(t *testing.T, files map[string]string) ([]string, Summary) {
		t.Helper()
		root := t.TempDir()
		for p, c := range files {
			write(t, root, p, c)
		}
		fs, sum := scanOK(t, NewWorkflow(Config{}), root)
		out := []string{}
		for _, f := range fs {
			out = append(out, strings.TrimPrefix(f.Rule, "gitlab-")+" "+f.Locations[0].File)
		}
		slices.Sort(out)
		return out, sum
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
		sum   Summary
	}{
		{"local", map[string]string{glMainFile: "include: /ci/a.yml\n", "ci/a.yml": image},
			[]string{"unpinned-image ci/a.yml"}, Summary{Files: 2}},
		{"nested", map[string]string{glMainFile: "include: [{local: ci/a.yml}]\n", "ci/a.yml": "include: ci/b.yml\n", "ci/b.yml": image},
			[]string{"unpinned-image ci/b.yml"}, Summary{Files: 3}},
		{"in a circle", map[string]string{glMainFile: "include: a.yml\n", "a.yml": "include: .gitlab-ci.yml\n"},
			[]string{}, Summary{Files: 2}},
		{"one star stays in its folder", map[string]string{glMainFile: "include: ci/*.yml\n", "ci/a.yml": image, "ci/d/b.yml": image},
			[]string{"unpinned-image ci/a.yml"}, Summary{Files: 2}},
		{"two stars do not", map[string]string{glMainFile: "include: ci/**.yml\n", "ci/a.yml": image, "ci/d/b.yml": image},
			[]string{"unpinned-image ci/a.yml", "unpinned-image ci/d/b.yml"}, Summary{Files: 3}},
		{"child pipeline", map[string]string{glMainFile: "t:\n  trigger: {include: c.yml}\n", "c.yml": "deploy:\n  script: [x]\n"},
			[]string{"deploy-from-any-branch c.yml"}, Summary{Files: 2}},
		{"child pipelines in a circle", map[string]string{glMainFile: "t:\n  trigger: {include: c.yml}\n", "c.yml": "u:\n  trigger: {include: [c.yml, .gitlab-ci.yml]}\n"},
			[]string{}, Summary{Files: 2}},
		{"a folder under a pipeline at the root", map[string]string{glMainFile: "a: {}\n", ".a/.gitlab-ci.yml": "include: a.yml\n", "a.yml": image},
			[]string{"unpinned-image a.yml"}, Summary{Files: 3}},
		{"not from .git", map[string]string{glMainFile: "include: '**.yml'\n", "a.yml": image, ".git/b.yml": image, "node_modules/c.yml": image},
			[]string{"unpinned-image a.yml"}, Summary{Files: 2}},
		{"nothing matches, twice", map[string]string{glMainFile: "include: no/*.yml\nt:\n  trigger: {include: no/*.yml}\n"}, []string{}, Summary{Files: 1, Unsupported: 1}},
		{"missing", map[string]string{glMainFile: "include: no.yml\n"}, []string{}, Summary{Files: 1, Unsupported: 1}},
		{"nothing matches", map[string]string{glMainFile: "include: no/*.yml\n"}, []string{}, Summary{Files: 1, Unsupported: 1}},
		{"a variable", map[string]string{glMainFile: "include: $X.yml\n"}, []string{}, Summary{Files: 1, Unsupported: 1}},
		{"up and out", map[string]string{glMainFile: "include: ../../a.yml\n", "a.yml": image},
			[]string{"unpinned-image a.yml"}, Summary{Files: 2}},
		{"a limit in an included file", map[string]string{glMainFile: "include: a.yml\ndeploy:\n  extends: .m\n", "a.yml": ".m:\n  only: [main]\n"},
			[]string{}, Summary{Files: 2}},
		{"the including file wins", map[string]string{glMainFile: "include: a.yml\ndeploy:\n  only: [branches]\n", "a.yml": "deploy:\n  only: [main]\n"},
			[]string{"deploy-from-any-branch .gitlab-ci.yml"}, Summary{Files: 2}},
		{"the later include wins", map[string]string{glMainFile: "include: [a.yml, b.yml]\n", "a.yml": "deploy:\n  only: [branches]\n", "b.yml": "deploy:\n  only: [main]\n"},
			[]string{}, Summary{Files: 3}},
		{"two repositories", map[string]string{"p/.gitlab-ci.yml": "include: a.yml\n", "p/a.yml": image, "q/.gitlab-ci.yml": "include: a.yml\n", "q/a.yml": "x: {image: debian}\n"},
			[]string{"unpinned-image p/a.yml", "unpinned-image q/a.yml"}, Summary{Files: 4}},
		{"a folder of the repository", map[string]string{".git/HEAD": "x", "p/.gitlab-ci.yml": "include: a.yml\n", "a.yml": image},
			[]string{"unpinned-image a.yml"}, Summary{Files: 2}},
		{"a file no pipeline names", map[string]string{"t/x.gitlab-ci.yml": image},
			[]string{"unpinned-image t/x.gitlab-ci.yml"}, Summary{Files: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, sum := scan(t, tc.files)
			if !reflect.DeepEqual(got, tc.want) || sum != tc.sum {
				t.Errorf("%q %+v, want %q %+v", got, sum, tc.want, tc.sum)
			}
		})
	}
}

func TestGitLabIncludeLimits(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, "a.yml", "x:\n  image: alpine\n")
	t.Run("a link to a file", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, glMainFile, "include: a.yml\n")
		if err := os.Symlink(filepath.Join(outside, "a.yml"), filepath.Join(root, "a.yml")); err != nil {
			t.Skip(err)
		}
		fs, sum := scanOK(t, NewWorkflow(Config{}), root)
		if len(fs) != 0 || sum.Files != 1 || sum.NotRegular == 0 {
			t.Errorf("%v %+v", fs, sum)
		}
	})
	t.Run("a link to a folder", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, glMainFile, "include: d/a.yml\n")
		if err := os.Symlink(outside, filepath.Join(root, "d")); err != nil {
			t.Skip(err)
		}
		if fs, _, err := NewWorkflow(Config{}).Scan(context.Background(), root); err == nil {
			t.Errorf("read through the link: %v", fs)
		}
	})
	t.Run("too large", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, glMainFile, "include: a.yml\n")
		write(t, root, "a.yml", strings.Repeat("# pad\n", 100))
		if _, sum := scanOK(t, NewWorkflow(Config{MaxFileSize: 200}), root); sum != (Summary{Files: 1, TooLarge: 1}) {
			t.Errorf("%+v", sum)
		}
	})
	t.Run("too many files", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, glMainFile, "include: c/*.yml\n")
		for i := range glMaxFiles {
			write(t, root, fmt.Sprintf("c/%d.yml", i), "a: {}\n")
		}
		if _, _, err := NewWorkflow(Config{}).Scan(context.Background(), root); err != errBudget {
			t.Errorf("= %v, want errBudget", err)
		}
	})
	t.Run("does not parse", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, glMainFile, "a: [\n")
		if _, _, err := NewWorkflow(Config{}).Scan(context.Background(), root); err != errWorkflow {
			t.Errorf("= %v, want errWorkflow", err)
		}
	})
	t.Run("stopped", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, glMainFile, "a: {}\n")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := NewWorkflow(Config{}).Scan(ctx, root); err == nil {
			t.Error("no error")
		}
	})
}

func FuzzParseGitLab(f *testing.F) {
	for _, s := range []string{"a: &a {x: 1}\nb:\n  <<: [*a]\n", "b:\n  rules: [!reference [a, rules]]\n", "spec: {}\n---\na: {script: [env]}\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		start := time.Now()
		defer func() {
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("%d bytes took %v", len(s), d)
			}
		}()
		top, err := parseGitLab([]byte(s))
		if err != nil {
			return
		}
		g := &glFile{rel: "f", top: top, c: &collector{file: "f"}, vars: glVars(top.get("variables"))}
		_ = g.check(context.Background())
	})
}
