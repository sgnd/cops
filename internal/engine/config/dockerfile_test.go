package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

// Each check has a Dockerfile it reports and one it does not.
func TestDockerfileChecks(t *testing.T) {
	const base = "FROM example.invalid/fake/base:1.0@sha256:" + "0000000000000000000000000000000000000000000000000000000000000000" + "\nUSER app\n"
	for _, tc := range []struct {
		name, rule, src string
		want            bool
	}{
		{"no USER", ruleRootUser, "FROM example.invalid/fake/base:1.0\nRUN true\n", true},
		{"USER root", ruleRootUser, "FROM example.invalid/fake/base:1.0\nUSER app\nUSER root\n", true},
		{"USER 0:0", ruleRootUser, "FROM example.invalid/fake/base:1.0\nUSER 0:0\n", true},
		{"root in final stage only", ruleRootUser, "FROM a:1 AS build\nUSER app\nFROM b:1\n", true},
		{"from a root stage", ruleRootUser, "FROM a:1 AS build\nFROM build\n", true},
		{"USER 00", ruleRootUser, "FROM a:1\nUSER 00\n", true},
		{"USER +0:1", ruleRootUser, "FROM a:1\nUSER +0:1\n", true},
		{"USER from a parent stage's ENV", ruleRootUser, "FROM a:1 AS b\nENV U=root\nFROM b\nUSER $U\n", true},
		{"USER 1000", ruleRootUser, "FROM a:1\nUSER 1000\n", false},
		{"USER from a parent stage's ENV, not root", ruleRootUser, "FROM a:1 AS b\nENV U=app\nFROM b\nUSER ${U}\n", false},
		{"USER app", ruleRootUser, "FROM example.invalid/fake/base:1.0\nUSER app\n", false},
		{"inherits USER from a stage", ruleRootUser, "FROM a:1 AS Build\nUSER app\nFROM build\nRUN true\n", false},
		{"USER from ARG", ruleRootUser, "FROM a:1\nARG U=app\nUSER $U\n", false},
		{"USER from ARG root", ruleRootUser, "FROM a:1\nARG U=root\nUSER ${U}\n", true},
		{"lower-case user", ruleRootUser, "from a:1\nuser app\n", false},

		{"latest", ruleUnpinnedBase, "FROM example.invalid/fake/base:latest\nUSER app\n", true},
		{"no tag", ruleUnpinnedBase, "FROM fakeimage\nUSER app\n", true},
		{"registry port, no tag", ruleUnpinnedBase, "FROM localhost:5000/fake/base\nUSER app\n", true},
		{"latest by ARG", ruleUnpinnedBase, "ARG V=latest\nFROM fake/base:${V}\nUSER app\n", true},
		{"platform flag", ruleUnpinnedBase, "FROM --platform=linux/amd64 fake/base AS x\nUSER app\n", true},
		{"tagged", ruleUnpinnedBase, "FROM fake/base:1.2\nUSER app\n", false},
		{"digest", ruleUnpinnedBase, base, false},
		{"scratch", ruleUnpinnedBase, "FROM scratch\nUSER 1000\n", false},
		{"earlier stage", ruleUnpinnedBase, "FROM fake/base:1 AS b\nFROM b\nUSER app\n", false},
		{"unknown variable", ruleUnpinnedBase, "FROM fake/base:$NOPE\nUSER app\n", false},

		{"tag without digest", ruleBaseNoDigest, "FROM fake/base:1.2\nUSER app\n", true},
		{"digest", ruleBaseNoDigest, base, false},

		{"ADD https", ruleAddRemoteURL, base + "ADD https://example.invalid/fake.tgz /opt/\n", true},
		{"ADD http JSON form", ruleAddRemoteURL, base + `ADD ["HTTP://example.invalid/fake.tgz", "/opt/"]` + "\n", true},
		{"ONBUILD ADD", ruleAddRemoteURL, base + "ONBUILD ADD https://example.invalid/f /f\n", true},
		{"ADD --checksum", ruleAddRemoteURL, base + "ADD --checksum=sha256:00 https://example.invalid/f /f\n", false},
		{"ADD local", ruleAddRemoteURL, base + "ADD fake.tgz /opt/\n", false},
		{"COPY https", ruleAddRemoteURL, base + "COPY https://example.invalid/f /f\n", false},
		{"ADD to a URL-looking destination", ruleAddRemoteURL, base + "ADD f https://x\n", false},

		{"curl | sh", rulePipeToShell, base + "RUN curl -fsSL https://example.invalid/i.sh | sh\n", true},
		{"wget | sudo bash", rulePipeToShell, base + "RUN wget -qO- https://example.invalid/i | sudo -E bash -s --\n", true},
		{"curl | /bin/bash over lines", rulePipeToShell, base + "RUN apt-get update && \\\n    curl -fsSL https://example.invalid/i \\\n    | /bin/bash\n", true},
		{"bash -c $(curl)", rulePipeToShell, base + `RUN bash -c "$(curl -fsSL https://example.invalid/i)"` + "\n", true},
		{"bash <(curl)", rulePipeToShell, base + "RUN bash <(curl -s https://example.invalid/i)\n", true},
		{"JSON form", rulePipeToShell, base + `RUN ["sh", "-c", "curl https://example.invalid/i | sh"]` + "\n", true},
		{"in a heredoc", rulePipeToShell, base + "RUN <<EOF\nset -e\ncurl https://example.invalid/i | sh\nEOF\n", true},
		{"curl | tee | sh", rulePipeToShell, base + "RUN curl -fsSL https://example.invalid/i | tee /tmp/i | sh\n", true},
		{"heredoc with a continuation", rulePipeToShell, base + "RUN <<EOF\ncurl -fsSL https://example.invalid/i \\\n  | bash\nEOF\n", true},
		{"curl to a file", rulePipeToShell, base + "RUN curl -o /tmp/i.sh https://example.invalid/i && sha256sum -c sums && sh /tmp/i.sh\n", false},
		{"curl || sh", rulePipeToShell, base + "RUN curl https://example.invalid/i || sh -c true\n", false},
		{"curl | tar", rulePipeToShell, base + "RUN curl https://example.invalid/f.tgz | tar xz\n", false},
		{"COPY heredoc body", rulePipeToShell, base + "COPY <<EOF /i.sh\ncurl https://example.invalid/i | sh\nEOF\n", false},

		{"ENV TOKEN=", ruleSecretVariable, base + "ENV FAKE_API_TOKEN=fake-not-real\n", true},
		{"ARG PASSWORD default", ruleSecretVariable, base + "ARG db_password=fake-not-real\n", true},
		{"old ENV form", ruleSecretVariable, base + "ENV PRIVATE_KEY fake not real\n", true},
		{"global ARG", ruleSecretVariable, "ARG SECRET=fake\n" + base, true},
		{"ARG without value", ruleSecretVariable, base + "ARG API_KEY\n", false},
		{"empty value", ruleSecretVariable, base + `ENV API_KEY=""` + "\n", false},
		{"a file of the secret", ruleSecretVariable, base + "ENV TOKEN_FILE=/run/secrets/t\n", false},
		{"harmless name", ruleSecretVariable, base + "ENV APP_PORT=8080\n", false},
	} {
		t.Run(tc.rule+"/"+tc.name, func(t *testing.T) {
			fs, err := docker(tc.src)
			if err != nil {
				t.Fatalf("does not parse: %v", err)
			}
			for _, f := range fs {
				if err := f.Validate(); err != nil {
					t.Fatalf("finding %s is not valid: %v", f.Rule, err)
				}
			}
			if got := hasRule(fs, tc.rule); got != tc.want {
				t.Errorf("%s reported = %v, want %v (rules %v)", tc.rule, got, tc.want, rulesOf(fs))
			}
		})
	}
}

// The reader follows the format: directives, continuations, comments in a
// continuation, heredocs and the escape directive.
func TestDockerfileReader(t *testing.T) {
	src := "# syntax=docker/dockerfile:1\n# escape=`\n\nfrom fake/base:1 as Build\n" +
		"run echo a `\n# a comment inside\n  && curl https://example.invalid/i `\n  | sh\n" +
		"RUN <<-A cat <<\"B\"\n\techo one\n\tA\nfake text\nB\n" +
		"user app\n"
	df, err := parseDockerfile([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	var cmds []string
	for _, in := range df.ins {
		cmds = append(cmds, in.cmd)
	}
	if strings.Join(cmds, " ") != "FROM RUN RUN USER" {
		t.Fatalf("instructions = %v", cmds)
	}
	if df.escape != '`' {
		t.Errorf("escape = %q", df.escape)
	}
	if run := df.ins[1]; run.line != 5 || !strings.Contains(run.args, "| sh") {
		t.Errorf("continued RUN = line %d %q", run.line, run.args)
	}
	if hd := df.ins[2].heredocs; len(hd) != 2 || hd[0] != "\techo one\n" || hd[1] != "fake text\n" {
		t.Errorf("heredocs = %q", hd)
	}
	if df.ins[3].line != 14 {
		t.Errorf("USER on line %d, want 14", df.ins[3].line)
	}
	fs, err := docker(src)
	if err != nil || !hasRule(fs, rulePipeToShell) || hasRule(fs, ruleRootUser) {
		t.Errorf("checks = %v, %v", rulesOf(fs), err)
	}
	// A shift or a here-string is not a heredoc.
	if _, err := parseDockerfile([]byte("FROM a:1\nRUN echo $((1<<3)) && cat<<x && cat <<< y\n")); err != nil {
		t.Errorf("a shift was read as a heredoc: %v", err)
	}
}

// A Dockerfile that does not parse fails, with fixed text.
func TestBadDockerfiles(t *testing.T) {
	for name, src := range map[string]string{
		"NUL byte":                 "FROM a:1\nRUN true\x00\n",
		"not UTF-8":                "FROM a:1\nRUN \xff\xfe\n",
		"binary garbage":           "\x7fELF\x02\x01\x01\x00\x00\x00",
		"unknown instruction":      "FROM a:1\nFAKE x\n",
		"no FROM":                  "RUN true\n",
		"empty":                    "",
		"RUN before FROM":          "ARG X=1\nRUN true\nFROM a:1\n",
		"heredoc never ends":       "FROM a:1\nRUN <<EOF\necho\n",
		"bad escape directive":     "# escape=x\nFROM a:1\n",
		"escape directive twice":   "# escape=`\n# escape=\\\nFROM a:1\n",
		"FROM with junk":           "FROM a:1 b c d\n",
		"USER with two words":      "FROM a:1\nUSER a b\n",
		"control chars in command": "FROM a:1\n\x1b[31mRUN true\n",
	} {
		t.Run(name, func(t *testing.T) {
			fs, err := docker(src)
			if err != errDockerfile || fs != nil {
				t.Errorf("= %v, %v; want errDockerfile", fs, err)
			}
		})
	}
}

// The value of a secret-looking variable never reaches a finding; a name
// with control characters is cleaned in the title.
func TestSecretVariableNeverHoldsTheValue(t *testing.T) {
	const value = "FAKE-VALUE-not-real-0123"
	src := "FROM a:1\nUSER app\nENV \"FAKE_\x1b[31mTOKEN‮\"=" + value + "\nARG MY_SECRET=" + value + "\n"
	fs, err := secretFindings([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("findings = %v", rulesOf(fs))
	}
	js, err := json.Marshal(fs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(js), value) || strings.Contains(string(js), "\x1b") || strings.Contains(string(js), `\u001b`) ||
		strings.Contains(string(js), "‮") || strings.Contains(string(js), `‮`) {
		t.Errorf("a finding holds the value or a control character: %s", js)
	}
	if !strings.Contains(string(js), "MY_SECRET") || fs[0].Locations[0].Line == 0 {
		t.Errorf("the finding does not name the variable and line: %s", js)
	}
	// The ID does not change with the value.
	fs2, _ := secretFindings([]byte(strings.ReplaceAll(src, value, "other-fake")))
	if len(fs2) != 2 {
		t.Fatalf("findings = %v", rulesOf(fs2))
	}
	if fs2[0].ID != fs[0].ID || fs2[1].ID != fs[1].ID {
		t.Error("the ID depends on the value")
	}
}

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"fake/action":                      "fake/action",
		"a\x1b[31mb‮c d\"e<f>":             "a31mbcdef",
		strings.Repeat("x", 500):           strings.Repeat("x", maxNameLen),
		"\x00\x01":                         "",
		"registry:5000/img@sha256:00+meta": "registry:5000/img@sha256:00+meta",
	} {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}

// secretFindings are the dockerfile-secret-variable findings of src, in
// the order of the file.
func secretFindings(src []byte) ([]finding.Finding, error) {
	fs, err := docker(string(src))
	var out []finding.Finding
	for _, f := range fs {
		if f.Rule == ruleSecretVariable {
			out = append(out, f)
		}
	}
	return out, err
}
