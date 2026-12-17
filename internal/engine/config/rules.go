package config

import (
	"strings"

	"github.com/sgnd/cops/internal/finding"
)

// rule is one check: its id, kind, severity, confidence, CWE and fixed
// text. A title may end in a name the check found (an image, an action,
// a variable name), cleaned by safeName first; nothing else from a file
// goes into a finding's text.
type rule struct {
	id         string
	kind       finding.Kind
	severity   finding.Severity
	confidence finding.Confidence
	cwe        string
	title      string
	fix        string
}

// The rule ids. They are stored in findings and waivers: a rename is a
// new rule.
const (
	ruleRootUser       = "dockerfile-root-user"
	ruleUnpinnedBase   = "dockerfile-unpinned-base-image"
	ruleBaseNoDigest   = "dockerfile-base-image-without-digest"
	ruleAddRemoteURL   = "dockerfile-add-remote-url"
	rulePipeToShell    = "dockerfile-pipe-to-shell"
	ruleSecretVariable = "dockerfile-secret-variable"

	ruleUnpinnedAction   = "workflow-unpinned-action"
	rulePRTargetCheckout = "workflow-pr-target-checkout"
	ruleDefaultPerms     = "workflow-default-permissions"
	ruleScriptInjection  = "workflow-script-injection"
	ruleSecretsInherit   = "workflow-secrets-inherit"
	ruleSelfHostedOnPR   = "workflow-self-hosted-runner-on-pr"

	ruleGLUnpinnedImage = "gitlab-unpinned-image"
	ruleGLImageNoDigest = "gitlab-image-without-digest"
	ruleGLDind          = "gitlab-docker-in-docker"
	ruleGLPrivileged    = "gitlab-privileged-container"
	ruleGLDockerSocket  = "gitlab-docker-socket"
	ruleGLPipeToShell   = "gitlab-pipe-to-shell"
	ruleGLPlainSecret   = "gitlab-secret-variable"
	ruleGLPrintsSecret  = "gitlab-prints-secret"
	ruleGLPrintsAll     = "gitlab-prints-all-variables"
	ruleGLDebugTrace    = "gitlab-debug-trace"
	ruleGLAnyBranch     = "gitlab-deploy-from-any-branch"
	ruleGLRemoteInclude = "gitlab-remote-include"
	ruleGLOtherProject  = "gitlab-include-not-read"
)

var rules = map[string]rule{
	ruleRootUser: {
		kind: finding.KindIaC, severity: finding.SeverityMedium, confidence: finding.ConfidenceMedium, cwe: "CWE-250",
		title: "the final stage of the Dockerfile runs as root",
		fix:   "add a USER instruction with a user that is not root to the final stage",
	},
	ruleUnpinnedBase: {
		kind: finding.KindIaC, severity: finding.SeverityMedium, confidence: finding.ConfidenceHigh, cwe: "CWE-1357",
		title: "a base image has no tag or the latest tag",
		fix:   "name a fixed version tag, and pin the image by digest",
	},
	ruleBaseNoDigest: {
		kind: finding.KindIaC, severity: finding.SeverityInfo, confidence: finding.ConfidenceHigh, cwe: "CWE-1357",
		title: "a base image is not pinned by digest",
		fix:   "add the image digest (@sha256:...) after the tag",
	},
	ruleAddRemoteURL: {
		kind: finding.KindIaC, severity: finding.SeverityMedium, confidence: finding.ConfidenceHigh, cwe: "CWE-494",
		title: "ADD fetches a remote URL without a checksum",
		fix:   "download the file in a RUN step and check its hash, or give ADD a --checksum",
	},
	rulePipeToShell: {
		kind: finding.KindIaC, severity: finding.SeverityHigh, confidence: finding.ConfidenceMedium, cwe: "CWE-494",
		title: "a RUN instruction pipes a download straight into a shell",
		fix:   "download the script to a file, check its hash, then run it",
	},
	ruleSecretVariable: {
		kind: finding.KindIaC, severity: finding.SeverityHigh, confidence: finding.ConfidenceMedium, cwe: "CWE-798",
		title: "a variable with a secret-looking name has a value in the Dockerfile",
		fix:   "pass the secret at build time with a build secret mount (RUN --mount=type=secret), never as ARG or ENV",
	},
	ruleUnpinnedAction: {
		kind: finding.KindWorkflow, severity: finding.SeverityMedium, confidence: finding.ConfidenceHigh, cwe: "CWE-829",
		title: "a third-party action is not pinned to a full commit SHA",
		fix:   "pin the action to a full 40-character commit SHA and keep the tag in a comment",
	},
	rulePRTargetCheckout: {
		kind: finding.KindWorkflow, severity: finding.SeverityCritical, confidence: finding.ConfidenceMedium, cwe: "CWE-829",
		title: "a pull_request_target workflow checks out the code of the pull request",
		fix:   "use the pull_request event for untrusted code, or never build or run the checked-out head in pull_request_target",
	},
	ruleDefaultPerms: {
		kind: finding.KindWorkflow, severity: finding.SeverityMedium, confidence: finding.ConfidenceHigh, cwe: "CWE-272",
		title: "a job runs with the default or write-all token permissions",
		fix:   "set permissions at the workflow or job level to the least the job needs, for example contents: read",
	},
	ruleScriptInjection: {
		kind: finding.KindWorkflow, severity: finding.SeverityHigh, confidence: finding.ConfidenceHigh, cwe: "CWE-78",
		title: "a script uses event text an outsider controls inside ${{ }}",
		fix:   "pass the value through an env: variable and use it as \"$VAR\" in the script",
	},
	ruleSecretsInherit: {
		kind: finding.KindWorkflow, severity: finding.SeverityMedium, confidence: finding.ConfidenceHigh, cwe: "CWE-200",
		title: "a reusable workflow gets every secret with secrets: inherit",
		fix:   "pass only the secrets the called workflow needs, by name",
	},
	ruleSelfHostedOnPR: {
		kind: finding.KindWorkflow, severity: finding.SeverityHigh, confidence: finding.ConfidenceMedium, cwe: "CWE-829",
		title: "a job on a self-hosted runner runs for pull requests",
		fix:   "run pull request jobs on GitHub-hosted runners, or on ephemeral self-hosted runners that hold no secrets",
	},
	ruleGLUnpinnedImage: {
		kind: finding.KindWorkflow, severity: finding.SeverityMedium, confidence: finding.ConfidenceHigh, cwe: "CWE-1357",
		title: "a job image has no tag or the latest tag",
		fix:   "name a fixed version tag, and pin the image by digest",
	},
	ruleGLImageNoDigest: {
		kind: finding.KindWorkflow, severity: finding.SeverityInfo, confidence: finding.ConfidenceHigh, cwe: "CWE-1357",
		title: "a job image is not pinned by digest",
		fix:   "add the image digest (@sha256:...) after the tag",
	},
	ruleGLDind: {
		kind: finding.KindWorkflow, severity: finding.SeverityMedium, confidence: finding.ConfidenceHigh, cwe: "CWE-250",
		title: "a job runs Docker in Docker, which needs a privileged runner",
		fix:   "build images without a daemon (rootless BuildKit or Buildah), or keep privileged runners for protected branches only",
	},
	ruleGLPrivileged: {
		kind: finding.KindWorkflow, severity: finding.SeverityHigh, confidence: finding.ConfidenceMedium, cwe: "CWE-250",
		title: "a script starts a privileged container",
		fix:   "drop --privileged and add only the capability or device the container needs",
	},
	ruleGLDockerSocket: {
		kind: finding.KindWorkflow, severity: finding.SeverityHigh, confidence: finding.ConfidenceMedium, cwe: "CWE-250",
		title: "a job uses the Docker socket of the runner, which is root on that machine",
		fix:   "build without the socket (rootless BuildKit or Buildah), and take the socket out of the runner configuration",
	},
	ruleGLPipeToShell: {
		kind: finding.KindWorkflow, severity: finding.SeverityHigh, confidence: finding.ConfidenceMedium, cwe: "CWE-494",
		title: "a script pipes a download straight into a shell",
		fix:   "download the script to a file, check its hash, then run it",
	},
	ruleGLPlainSecret: {
		kind: finding.KindWorkflow, severity: finding.SeverityHigh, confidence: finding.ConfidenceMedium, cwe: "CWE-798",
		title: "a variable with a secret-looking name has its value in the file",
		fix:   "revoke the secret, then set the new one as a masked and protected CI/CD variable or read it from a secret manager",
	},
	ruleGLPrintsSecret: {
		kind: finding.KindWorkflow, severity: finding.SeverityHigh, confidence: finding.ConfidenceMedium, cwe: "CWE-532",
		title: "a script prints a secret to the job log",
		fix:   "take the line out, then revoke the secret if the job ever ran: masking does not cover every value",
	},
	ruleGLPrintsAll: {
		kind: finding.KindWorkflow, severity: finding.SeverityMedium, confidence: finding.ConfidenceMedium, cwe: "CWE-532",
		title: "a script prints all variables to the job log",
		fix:   "print only the variables you need, by name",
	},
	ruleGLDebugTrace: {
		kind: finding.KindWorkflow, severity: finding.SeverityHigh, confidence: finding.ConfidenceHigh, cwe: "CWE-532",
		title: "CI_DEBUG_TRACE is on, which writes every variable to the job log",
		fix:   "take CI_DEBUG_TRACE out of the file and delete the job logs it made",
	},
	ruleGLAnyBranch: {
		kind: finding.KindWorkflow, severity: finding.SeverityMedium, confidence: finding.ConfidenceMedium, cwe: "CWE-863",
		title: "a deploy job runs on any branch",
		fix:   "add rules that name the branch or tag that may be deployed, and protect that branch",
	},
	ruleGLRemoteInclude: {
		kind: finding.KindWorkflow, severity: finding.SeverityMedium, confidence: finding.ConfidenceHigh, cwe: "CWE-829",
		title: "the pipeline includes a file from a web address without a checksum",
		fix:   "copy the file into the repository, or add integrity with its SHA-256",
	},
	ruleGLOtherProject: {
		kind: finding.KindWorkflow, severity: finding.SeverityInfo, confidence: finding.ConfidenceHigh, cwe: "CWE-829",
		title: "part of the pipeline is not in this repository and was not read",
		fix:   "check it where it is kept, and include another project at a tag or a commit",
	},
}

// maxNameLen caps a name put into a title.
const maxNameLen = 100

// safeName returns s with every character outside letters, digits and
// . _ / : @ - + dropped, cut to maxNameLen bytes. It is "" when nothing is
// left. Control, bidi and zero-width characters, quotes, spaces and
// everything a terminal or a report could read as markup are gone.
func safeName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxNameLen; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '/', c == ':', c == '@', c == '-', c == '+':
			b.WriteByte(c)
		}
	}
	return b.String()
}

// newFinding builds the finding of rule id at file and line. name, when
// not empty, is cleaned and added to the title. content makes the ID: what
// makes this problem at that place, never a secret's value.
func newFinding(id, file string, line int, name, content string) (finding.Finding, error) {
	r, ok := rules[id]
	if !ok {
		return finding.Finding{}, errRule
	}
	fid, err := finding.ID(r.kind, id, file, content)
	if err != nil {
		return finding.Finding{}, errPath
	}
	title := r.title
	if n := safeName(name); n != "" {
		title += ": " + n
	}
	return finding.Finding{
		ID:         fid,
		Kind:       r.kind,
		Rule:       id,
		Severity:   r.severity,
		Confidence: r.confidence,
		Engines:    []string{engineName(r.kind)},
		CWE:        r.cwe,
		Locations:  []finding.Location{{File: file, Line: line}},
		Title:      title,
		Fix:        r.fix,
		Reachable:  finding.ReachableUnknown,
		Status:     finding.StatusNew,
	}, nil
}

// engineName is the name of the engine of a kind.
func engineName(k finding.Kind) string {
	if k == finding.KindWorkflow {
		return NameWorkflow
	}
	return NameIaC
}

// collector gathers the findings of one file, at most
// maxFindingsPerFile. Past the cap it keeps the most severe: a new
// finding takes the place of a less severe one, and the one left out is
// counted, never built twice.
type collector struct {
	file   string
	out    []finding.Finding
	capped int
	low    int  // index in out of a least severe finding, when lowOK
	lowOK  bool // low is up to date
}

func (c *collector) add(rule string, line int, name, content string) error {
	r, ok := rules[rule]
	if !ok {
		return errRule
	}
	if len(c.out) >= maxFindingsPerFile {
		c.capped++
		if !c.lowOK {
			c.low, c.lowOK = 0, true
			for i, f := range c.out {
				if f.Severity < c.out[c.low].Severity {
					c.low = i
				}
			}
		}
		if r.severity <= c.out[c.low].Severity {
			return nil
		}
	}
	f, err := newFinding(rule, c.file, line, name, content)
	if err != nil {
		return err
	}
	if len(c.out) >= maxFindingsPerFile {
		c.out[c.low] = f
		c.lowOK = false
		return nil
	}
	c.out = append(c.out, f)
	return nil
}
