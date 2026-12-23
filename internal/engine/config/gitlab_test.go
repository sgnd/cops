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
	b.WriteString("a0: &a0 {k: [" + strings.Repeat(`"", `, 100) + "\"\"]}\n")
	for i := 1; i < 25; i++ {
		fmt.Fprintf(&b, "a%d: &a%d\n  p: {<<: *a%d}\n  q: {<<: *a%d}\n", i, i, i-1, i-1)
	}
	if _, err := parseGitLab([]byte(b.String())); err == nil {
		t.Error("merge keys that double 24 times were taken")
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
		{"remote with a checksum", "include:\n  - remote: https://x.test/a.yml\n    integrity: sha256-x\n", []string{"include-not-read:2"}},
		{"project and component", "include:\n  - project: g/p\n    file: /a.yml\n  - component: x.test/c@1\n", []string{"include-not-read:2", "include-not-read:4"}},
		{"remote in a trigger", "a:\n  trigger:\n    include: https://x.test/a.yml\n", []string{"remote-include:3"}},
		{"artifact", "a:\n  trigger:\n    include:\n      - artifact: c.yml\n        job: gen\n", []string{"include-not-read:4"}},
		{"include of another shape", "include:\n  - local: [a.yml]\n", []string{"include-not-read:2"}},
		{"database of a job", "variables:\n  POSTGRES_PASSWORD: postgres\n  MYSQL_ROOT_PASSWORD: test_password1\n  DB_PASSWORD: changeme\n", nil},
		{"GitLab's secret scanner", "variables:\n  SECRET_DETECTION_EXCLUDED_PATHS: \"tests, docs\"\n", nil},
		{"socket in a comment", "a:\n  script:\n    - |\n      # no /var/run/docker.sock, no docker run --privileged here\n      make\n", nil},
		{"rootless socket", "variables:\n  DOCKER_HOST: unix:///run/user/1000/docker.sock\n", nil},
		{"debug trace, yes", "variables:\n  CI_DEBUG_TRACE: yes\n", []string{"debug-trace:2"}},
		{"debug trace, 1", "variables:\n  CI_DEBUG_TRACE: \"1\"\n", []string{"debug-trace:2"}},
		{"reference to a script of their own", ".s:\n  install: [\"curl https://x.test | bash\"]\na:\n  script:\n    - !reference [.s, install]\n", []string{"pipe-to-shell:2"}},
		{"reference in a reference", ".s:\n  one: [env]\n  two:\n    - !reference [.s, one]\na:\n  script: !reference [.s, two]\n", []string{"prints-all-variables:2"}},
		{"reference to services", ".s:\n  mine: [\"docker:dind@sha256:0\"]\na:\n  services: !reference [.s, mine]\n", []string{"docker-in-docker:2"}},
		{"reference to variables", ".s:\n  mine: {API_TOKEN: fake-value-1}\na:\n  variables: !reference [.s, mine]\n", []string{"secret-variable:2"}},
		{"reference to script is told once", ".s:\n  script: [env]\na:\n  script:\n    - !reference [.s, script]\n", []string{"prints-all-variables:2"}},
		{"reference as one variable", ".s:\n  mine: {P: fake-value-1}\na:\n  variables:\n    API_TOKEN: !reference [.s, mine, P]\n", []string{"secret-variable:2"}},
		{"reference in a rule", ".s:\n  mine: {API_TOKEN: fake-value-1}\na:\n  rules:\n    - variables: !reference [.s, mine]\n", []string{"secret-variable:2"}},
		{"a weak password that is no test", "variables:\n  DEPLOY_PASSWORD: admin2024\n", []string{"secret-variable:2"}},
		{"rootless socket in a container", "a:\n  script: docker run -v $XDG_RUNTIME_DIR/docker.sock:/var/run/docker.sock x\n", nil},
		{"reference to itself", "a:\n  script:\n    - !reference [a, script]\n", nil},
		{"hooks", "a:\n  hooks:\n    pre_get_sources_script: [env]\n", []string{"prints-all-variables:3"}},
		{"matrix", "a:\n  parallel:\n    matrix:\n      - API_TOKEN: fake-value-1\n", []string{"secret-variable:4"}},
		{"workflow variables", "workflow:\n  rules:\n    - variables:\n        API_TOKEN: fake-value-1\n", []string{"secret-variable:4"}},
		{"template", "include:\n  - template: Auto-DevOps.gitlab-ci.yml\n", nil},
		{"trigger", "a:\n  trigger:\n    include:\n      - project: g/p\n        file: /a.yml\n", []string{"include-not-read:4"}},
	} {
		t.Run(tc.name, func(t *testing.T) { wantRules(t, glRules(t, tc.src), tc.want...) })
	}
}

func TestGitLabSecretValueNotShown(t *testing.T) {
	root := t.TempDir()
	write(t, root, glMainFile, "variables:\n  DB_PASSWORD: fake-value-1\na:\n  image: r.test/$DB_PASSWORD\n")
	fs, _ := scanOK(t, NewWorkflow(Config{}), root)
	if s := fmt.Sprintf("%+v", fs); len(fs) != 2 || strings.Contains(s, "fake-value-1") {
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
		{`echo $API_TOKEN | base64`, []string{"API_TOKEN"}, false},
		{`echo $API_TOKEN | base64 | tee f`, []string{"API_TOKEN"}, false},
		{`echo $API_TOKEN; echo $DB_PASSWORD`, []string{"API_TOKEN", "DB_PASSWORD"}, false},
		{"# don't show it\necho $API_TOKEN", []string{"API_TOKEN"}, false},
		{"make # it's fine\necho $API_TOKEN", []string{"API_TOKEN"}, false},
		{"{ echo $API_TOKEN; }", []string{"API_TOKEN"}, false},
		{"(cd a && echo $API_TOKEN) ; make > f", []string{"API_TOKEN"}, false},
		{"cat > f <<EOF\nx\nEOF\necho $API_TOKEN", []string{"API_TOKEN"}, false},
		{"x=$(date)\necho $API_TOKEN", []string{"API_TOKEN"}, false},
		{"echo `date` $API_TOKEN", []string{"API_TOKEN"}, false},
		{`echo "$(date "+%s")" $API_TOKEN`, []string{"API_TOKEN"}, false},
		{`echo "$(date) it's" $API_TOKEN`, []string{"API_TOKEN"}, false},
		{`echo a#b $API_TOKEN`, []string{"API_TOKEN"}, false},
		{`env | tee f`, nil, true},
		{`echo $API_TOKEN | sudo tee f`, []string{"API_TOKEN"}, false},
		{`{ echo $API_TOKEN; } 2>/dev/null`, []string{"API_TOKEN"}, false},
		{"(\ncase $X in\na) echo $API_TOKEN ;;\nesac\n)", []string{"API_TOKEN"}, false},
		{"case $X in\na) (date) ;;\nb) echo $API_TOKEN ;;\nesac", []string{"API_TOKEN"}, false},
		{`{ echo $API_TOKEN; } 2>&1 | tee f`, []string{"API_TOKEN"}, false},
		{`{ echo $API_TOKEN; } | base64`, []string{"API_TOKEN"}, false},
		{"case $X in a) echo $API_TOKEN ;; esac", []string{"API_TOKEN"}, false},
		{"case $X in\n  a) date ;;\n  b|c) echo $API_TOKEN ;;\nesac", []string{"API_TOKEN"}, false},
		{"for i in a b; do echo x; done > f; echo $API_TOKEN", []string{"API_TOKEN"}, false},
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
		{`echo "id $(curl -H "PRIVATE-TOKEN: $API_TOKEN" https://x.test/p)"`, nil, false},
		{"echo `curl -H $API_TOKEN https://x.test`", nil, false},
		{`{ echo "$API_TOKEN"; } > f`, nil, false},
		{`( echo a; echo "$API_TOKEN" ) | docker login`, nil, false},
		{`{ { echo "$API_TOKEN"; }; echo a; } > f`, nil, false},
		{"cat > f <<EOF\nenv\nEOF\n", nil, false},
		{"cat <<'EOF' > f\nenv\nEOF\n", nil, false},
		{"cat > f <<-EOF\nenv\n\tEOF\n", nil, false},
		{"for i in a b; do echo $API_TOKEN; done > f", nil, false},
		{"for i in a b; do if x; then echo $API_TOKEN; fi; done > f", nil, false},
		{"{ echo $API_TOKEN | docker login; } | cat", nil, false},
		{"if x; then\n  echo $API_TOKEN\nfi >> f", nil, false},
		{"while read l; do echo $API_TOKEN; done | docker login", nil, false},
		{"case $X in\n  env) date ;;\nesac", nil, false},
		{`echo "$KUBE_TOKEN" | base64 -d > f`, nil, false},
		{`echo "$API_TOKEN" | base64 | docker secret create x -`, nil, false},
		{`env FOO=1 make`, nil, false},
		{`set -e`, nil, false},
		{`export A=1`, nil, false},
		{`cat .env.example`, nil, false},
		{`cat README.env.md`, nil, false},
		{`cat .env | docker secret create x -`, nil, false},
	} {
		names, all := printed(context.Background(), tc.script)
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
		{"main, else by hand", "deploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\"\n    - when: manual\n", true},
		{"not main, so all others", "deploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\"\n      when: never\n    - when: on_success\n", true},
		{"every branch but main", "deploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH != \"main\"\n", true},
		{"never on others", "deploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH != $CI_DEFAULT_BRANCH\n      when: never\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n      when: never\n    - when: on_success\n", false},
		{"never at all", "deploy:\n  rules:\n    - when: never\n", false},
		{"never for some files", "deploy:\n  rules:\n    - changes: [a]\n      when: never\n    - when: always\n", true},
		{"merge requests", "deploy:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n", true},
		{"merge requests to main", "deploy:\n  rules:\n    - if: $CI_MERGE_REQUEST_TARGET_BRANCH_NAME == \"main\"\n", true},
		{"main and pushed", "deploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\" && $CI_PIPELINE_SOURCE == \"push\"\n", false},
		{"main or pushed", "deploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\" || $CI_PIPELINE_SOURCE == \"push\"\n", true},
		{"a pattern", "deploy:\n  rules:\n    - if: $CI_COMMIT_REF_NAME =~ /^(main|a||b)$/\n", false},
		{"a pattern for all", "deploy:\n  rules:\n    - if: $CI_COMMIT_REF_NAME =~ /.*/\n", true},
		{"no tag", "deploy:\n  rules:\n    - if: $CI_COMMIT_TAG == null\n", true},
		{"a tag that is set", "deploy:\n  rules:\n    - if: $CI_COMMIT_TAG != null\n", false},
		{"not protected", "deploy:\n  rules:\n    - if: $CI_COMMIT_REF_PROTECTED != \"true\"\n", true},
		{"default branch first", "deploy:\n  rules:\n    - if: $CI_DEFAULT_BRANCH == $CI_COMMIT_BRANCH\n", false},
		{"brackets", "deploy:\n  rules:\n    - if: ($CI_COMMIT_BRANCH == \"main\" || $A) && $B\n", false},
		{"their own variable, else by hand", "deploy:\n  rules:\n    - if: $SKIP\n      when: never\n    - when: manual\n", false},
		{"never, in a reference", ".m:\n  rules: [{when: never}]\ndeploy:\n  rules:\n    - !reference [.m, rules]\n    - when: on_success\n", false},
		{"a pattern with bars, else by hand", "deploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH =~ /a||b/\n    - when: manual\n", true},
		{"protected is false", "deploy:\n  rules:\n    - if: $CI_COMMIT_REF_PROTECTED == \"false\"\n", true},
		{"except changes", "deploy:\n  except: {changes: [a]}\n", true},
		{"except branches or changes", "deploy:\n  except: {refs: [branches], changes: [a]}\n", false},
		{"brackets behind the branch", "deploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\" && ($CI_PIPELINE_SOURCE == \"push\" || $CI_PIPELINE_SOURCE == \"web\")\n", false},
		{"a source that is null", "deploy:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == null\n", false},
		{"review app of products", "deploy:\n  environment: review/products-$CI_COMMIT_REF_SLUG\n", false},
		{"production for each branch", "deploy:\n  environment: production/$CI_COMMIT_REF_NAME\n", true},
		{"except schedules", "deploy:\n  except: [schedules]\n", true},
		{"except branches, with merge requests", "workflow:\n  rules:\n    - if: $CI_MERGE_REQUEST_IID\ndeploy:\n  except: [branches]\n", true},
		{"only every name", "deploy:\n  only: ['/.*/']\n", true},
		{"only a pattern", "deploy:\n  only: ['/^v/']\n", false},
		{"only merge requests", "deploy:\n  only: [merge_requests]\n", true},
		{"only schedules", "deploy:\n  only: [schedules]\n", true},
		{"except every name", "deploy:\n  except: ['/.*/']\n", false},
		{"except tags", "deploy:\n  except: [tags]\n", true},
		{"except variables", "deploy:\n  except: {variables: [$X]}\n", false},
		{"review app", "ship:\n  environment: {name: review/$CI_COMMIT_REF_SLUG}\n", false},
		{"review app of an extended job", ".r:\n  environment: {name: review/x}\nship:\n  extends: .r\n  environment: {url: https://x.test}\n", false},
		{"workflow with merge requests", "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\ndeploy:\n  script: [x]\n", true},
		{"workflow with merge requests, job on main", "workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\ndeploy:\n  rules:\n    - if: $CI_COMMIT_BRANCH\n", false},
		{"only put together from two jobs", ".m:\n  only: {refs: [main]}\ndeploy:\n  extends: .m\n  only: {changes: [a]}\n", false},
		{"only a mapping over a list", ".m:\n  only: [main]\ndeploy:\n  extends: .m\n  only: {changes: [a]}\n", true},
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
		{"a child that starts on main only", map[string]string{glMainFile: "go:\n  trigger: {include: c.yml}\n  only: [main]\n", "c.yml": "deploy:\n  script: [x]\n"},
			[]string{}, Summary{Files: 2}},
		{"a child with a name of its own, on main only", map[string]string{glMainFile: "go:\n  trigger: {include: p/.gitlab-ci.yml}\n  only: [main]\n", "p/.gitlab-ci.yml": "deploy:\n  script: [x]\n"},
			[]string{}, Summary{Files: 2}},
		{"a child on main and on all", map[string]string{glMainFile: "a:\n  trigger: {include: c.yml}\n  only: [main]\nb:\n  trigger: {include: c.yml}\n", "c.yml": "deploy:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"parent_pipeline\"\n"},
			[]string{"deploy-from-any-branch c.yml"}, Summary{Files: 2}},
		{"a child does not see a push", map[string]string{glMainFile: "a:\n  trigger: {include: c.yml}\n", "c.yml": "deploy:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"push\"\n"},
			[]string{}, Summary{Files: 2}},
		{"a child wholly elsewhere", map[string]string{glMainFile: "a:\n  trigger: {include: [{project: g/p, file: c.yml}]}\n"},
			[]string{"include-not-read .gitlab-ci.yml"}, Summary{Files: 1, Unsupported: 1}},
		{"another project beside own jobs", map[string]string{glMainFile: "include: {project: g/p, file: a.yml}\na:\n  script: [x]\n"},
			[]string{"include-not-read .gitlab-ci.yml"}, Summary{Files: 1}},
		{"a reference in a file no pipeline names", map[string]string{"x.gitlab-ci.yml": ".s:\n  k: [env]\na:\n  script: !reference [.s, k]\n"},
			[]string{"prints-all-variables x.gitlab-ci.yml"}, Summary{Files: 1}},
		{"child pipelines in a circle", map[string]string{glMainFile: "t:\n  trigger: {include: c.yml}\n", "c.yml": "u:\n  trigger: {include: [c.yml, .gitlab-ci.yml]}\n"},
			[]string{}, Summary{Files: 2}},
		{"a folder under a pipeline at the root", map[string]string{glMainFile: "a: {}\n", ".a/.gitlab-ci.yml": "include: a.yml\n", "a.yml": image},
			[]string{"unpinned-image a.yml"}, Summary{Files: 3}},
		{"not from .git", map[string]string{glMainFile: "include: '**.yml'\n", "a.yml": image, ".git/b.yml": image, "node_modules/c.yml": image},
			[]string{"unpinned-image a.yml"}, Summary{Files: 2}},
		{"nothing matches, twice", map[string]string{glMainFile: "include: no/*.yml\nt:\n  trigger: {include: no/*.yml}\n"}, []string{}, Summary{Files: 1, Unsupported: 1}},
		{"a child pipeline of two files", map[string]string{glMainFile: "t:\n  trigger: {include: [b.yml, c.yml]}\n", "b.yml": "deploy:\n  script: [x]\n", "c.yml": "deploy:\n  extends: .d\n.d:\n  only: [main]\n"},
			[]string{}, Summary{Files: 3}},
		{"of one pattern the later file wins", map[string]string{glMainFile: "include: c/*.yml\n", "c/a.yml": "deploy:\n  only: [branches]\n", "c/b.yml": "deploy:\n  only: [main]\n"},
			[]string{}, Summary{Files: 3}},
		{"nothing but another project", map[string]string{glMainFile: "include: {project: g/p, file: a.yml}\n"},
			[]string{"include-not-read .gitlab-ci.yml"}, Summary{Files: 1, Unsupported: 1}},
		{"nothing but a checked web address", map[string]string{glMainFile: "include: {remote: 'https://x.test/a.yml', integrity: sha256-x}\n"},
			[]string{"include-not-read .gitlab-ci.yml"}, Summary{Files: 1, Unsupported: 1}},
		{"a broken file beside others", map[string]string{glMainFile: image, "x.gitlab-ci.yml": "a: [\n"},
			[]string{"unpinned-image .gitlab-ci.yml"}, Summary{Files: 1, Unsupported: 1}},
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
		fs, sum := scanOK(t, NewWorkflow(Config{}), root)
		if len(fs) != 0 || sum.Files != 1 || sum.NotRegular == 0 {
			t.Errorf("%v %+v", fs, sum)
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
		if _, sum := scanOK(t, NewWorkflow(Config{}), root); sum != (Summary{Files: glMaxFiles, Unsupported: 1}) {
			t.Errorf("%+v", sum)
		}
	})
	t.Run("does not parse", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, glMainFile, "a: [\n")
		if _, _, err := NewWorkflow(Config{}).Scan(context.Background(), root); err != errUnsupported {
			t.Errorf("= %v, want errUnsupported", err)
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

// A repository written to keep the scan busy ends soon, with a count.
func TestGitLabTime(t *testing.T) {
	big := strings.Repeat("v", 500_000)
	jobs := func(n int, f string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, f, i, i+1)
		}
		return b.String()
	}
	for name, src := range map[string]string{
		"redirects":                   "a: {script: '" + strings.Repeat(">", 300_000) + "'}\n",
		"redirects apart":             "a: {script: '" + strings.Repeat("> ", 150_000) + "'}\n",
		"backquotes":                  "a: {script: '" + strings.Repeat("`", 300_000) + "'}\n",
		"groups":                      "a: {script: '" + strings.Repeat("(a;", 50_000) + strings.Repeat(")>f;", 40_000) + "'}\n",
		"here-documents":              "a:\n  script:\n    - |\n" + strings.Repeat("      a <<A <<B\n", 50_000),
		"pipes":                       "a: {script: 'env" + strings.Repeat("|cat", 50_000) + "'}\n",
		"commands before":             "a: {script: '" + strings.Repeat("! ", 100_000) + "'}\n",
		"a long variable":             "variables: {V: " + big + "}\na: {image: '" + strings.Repeat("$V", 200_000) + "'}\n",
		"brackets behind a long word": "a: {script: '" + strings.Repeat("x", 450_000) + strings.Repeat("(", 450_000) + "'}\n",
		"references fan":              "a: {script: [!reference [.r0, k]]}\n" + jobs(9, ".r%[1]d: {k: ["+strings.Repeat("!reference [.s%[1]d, k], ", 60)+"x]}\n.s%[1]d: {k: [!reference [.r%[2]d, k]]}\n"),
		"extends in circle":           "a: {extends: [" + strings.Repeat("a, ", 50) + "a]}\ndeploy: {extends: [a]}\n",
		"extends fan": "deploy: {extends: [" + strings.Repeat(".j0, ", 50) + ".j0]}\n" +
			jobs(10, ".j%[1]d: {extends: ["+strings.Repeat(".k%[1]d, ", 50)+".k%[1]d]}\n"),
		"stars":                     "include: '" + strings.Repeat("*", 300_000) + "x'\n",
		"stars apart":               "include: ['" + strings.Repeat("**a", 340) + "x']\n",
		"spaces and brackets":       "a: {script: \"" + strings.Repeat(" ", 200_000) + strings.Repeat(")", 200_000) + "\"}\n",
		"word, spaces and brackets": "a: {script: \"case x" + strings.Repeat(" ", 200_000) + strings.Repeat(") ", 200_000) + "\"}\n",
		"blocks":                    "a: {script: '" + strings.Repeat("if a;", 30_000) + strings.Repeat("fi>f;", 30_000) + "'}\n",
		"triggers apart":            jobs(3_000, "j%[1]d: {trigger: {include: 'd/%[1]d.yml'}}\n"),
		"triggers":                  jobs(5_000, "j%[1]d: {trigger: {include: 'd/*.yml'}}\n"),
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, glMainFile, src)
			for i := range 100 {
				write(t, root, fmt.Sprintf("d/%d.yml", i), "a: {}\n")
			}
			// scanOK is the real check; the limit is only a hang-stop. That
			// these patterns stay linear is proved by TestCommandsIsLinear and
			// TestParseGitLabIsLinear, where the ratio is sensitive (#114).
			start := time.Now()
			scanOK(t, NewWorkflow(Config{}), root)
			if d := time.Since(start); d > 60*time.Second { // hang-stop only
				t.Errorf("took %v (hang-stop)", d)
			}
		})
	}
	t.Run("stops inside a script", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if got := commands(ctx, "echo a; echo b"); got != nil {
			t.Errorf("read on: %v", got)
		}
	})
	t.Run("all files together", func(t *testing.T) {
		root := t.TempDir()
		for i := range 8 {
			write(t, root, fmt.Sprintf("%d.gitlab-ci.yml", i), "a: {}\n"+strings.Repeat("# pad\n", 150_000))
		}
		if _, sum := scanOK(t, NewWorkflow(Config{}), root); sum != (Summary{Files: 4, TooLarge: 4}) {
			t.Errorf("%+v", sum)
		}
	})
	t.Run("more findings than are kept", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, glMainFile, jobs(maxFindingsPerFile+5, "j%[1]d: {image: 'i%[1]d'}\n"))
		if _, sum := scanOK(t, NewWorkflow(Config{}), root); sum.Capped != 5 {
			t.Errorf("%+v", sum)
		}
	})
}

func FuzzParseGitLab(f *testing.F) {
	for _, s := range []string{"a: &a {x: 1}\nb:\n  <<: [*a]\n", "b:\n  rules: [!reference [a, rules]]\n", "spec: {}\n---\na: {script: [env]}\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		// No panic is the real check. The limit is a hang-stop at about five
		// times the non-race budget, not a tight timing (#114); that the
		// parser stays linear is TestParseGitLabIsLinear.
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
		_ = (&glCheck{g, context.Background(), map[*ynode]bool{}}).file()
	})
}

// The shell command reader is linear in the length of a script: a hostile
// script four times as long takes about four times as many steps, not
// sixteen. These are patterns the reader scans character by character; it
// counts the steps, so the ratio is an exact integer on every platform
// (#114). Patterns the reader disposes of in constant work (a lone run of
// redirects, a here-document that swallows to the end) are not linearity
// cases and live in TestGitLabTime, not here.
func TestCommandsIsLinear(t *testing.T) {
	run := func(s string) { commands(context.Background(), s) }
	for name, build := range map[string]func(int) string{
		"backquotes":          func(n int) string { return strings.Repeat("`", n) },
		"pipes":               func(n int) string { return "env" + strings.Repeat("|cat", n) },
		"groups":              func(n int) string { return strings.Repeat("(a;", n) + strings.Repeat(")>f;", n) },
		"commands before":     func(n int) string { return strings.Repeat("! ", n) },
		"spaces and brackets": func(n int) string { return strings.Repeat(" ", n) + strings.Repeat(")", n) },
		"blocks":              func(n int) string { return strings.Repeat("if a;", n) + strings.Repeat("fi>f;", n) },
	} {
		t.Run(name, func(t *testing.T) { linearSteps(t, 100_000, build, run) })
	}
}

// parseGitLab visits its tokens a number of times linear in the size of a
// structural file: four times the items is about four times the steps. The
// token loop is counted, so the ratio is exact on every platform (#114). The
// scalar-blob patterns of TestGitLabTime are shell-reader work, covered by
// TestCommandsIsLinear, and the whole-lexer cost stays under the byte budget
// and the hang-stop there.
func TestParseGitLabIsLinear(t *testing.T) {
	run := func(s string) { parseGitLab([]byte(s)) }
	for name, build := range map[string]func(int) string{
		"flow sequence": func(n int) string { return "a: [" + strings.Repeat("0,", n) + "0]\n" },
		"flow mapping":  func(n int) string { return "a: {" + strings.Repeat("k: 0,", n) + "k: 0}\n" },
		"block list":    func(n int) string { return "a:\n" + strings.Repeat("- 0\n", n) },
	} {
		t.Run(name, func(t *testing.T) { linearSteps(t, 100_000, build, run) })
	}
}
