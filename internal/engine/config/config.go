// Package config holds two engines of cops: the iac engine reads
// Dockerfiles and the workflow engine reads the files of
// GitHub Actions and GitLab CI under a folder, and each reports insecure settings as findings of its
// kind. One engine per kind keeps each kind's counts its own, and a
// failure of one kind never fails the other. They are written for cops.
// They only read files: they never run Docker, a CI system or another
// scanner.
//
// The checks are written in Go. Checks written in Rego, and evaluating
// them, come in a later change: the Rego library needs its own review.
//
// # Dockerfiles
//
// Files named Dockerfile or Containerfile, alone or joined to a suffix or
// a prefix by a dot, a dash or an underscore (Dockerfile.dev,
// Dockerfile-prod, Dockerfile_ci, api.Dockerfile, dev-Containerfile),
// matched without case, are read. A name with "dockerfile" or
// "containerfile" in it and a documentation, script or data extension
// (.md, .txt, .sh, .py, .json, .yml and the like) is not a Dockerfile and
// is not read; one with a template extension (.j2, .tmpl, .tpl, .template,
// .erb, .in) and any other name with those words in it are counted as
// unsupported.
//
// The reader follows the Dockerfile format: parser directives at the top
// (the escape directive changes the line continuation character), comment
// lines, line continuations, case-insensitive instructions, the JSON form
// of RUN, ADD and COPY, heredocs (<<EOF, <<-EOF, quoted words), FROM with
// --platform and AS, and ARG and ENV in both forms. A file that is not
// valid UTF-8, holds a NUL byte, has an unknown instruction, an
// instruction other than ARG before the first FROM, no FROM, a heredoc
// that does not end or a FROM of the wrong shape does not parse, and the
// engine fails. Its checks:
//
//   - dockerfile-root-user: the final stage has no USER, or its last USER
//     is root or a number equal to 0 (0, 00, +0). A stage built FROM
//     another stage inherits that stage's user and ENV; any other base
//     image counts as root. A USER set by a variable the file does not give
//     a value for is not reported.
//   - dockerfile-unpinned-base-image: a FROM image with no tag, or the tag
//     latest, and no digest. dockerfile-base-image-without-digest (info):
//     a FROM image with a tag and no digest. scratch, a FROM of an earlier
//     stage, and an image the file's ARG defaults cannot resolve are not
//     reported.
//   - dockerfile-add-remote-url: ADD of an http or https URL without
//     --checksum.
//   - dockerfile-pipe-to-shell: a RUN (heredoc bodies included, with their
//     backslash continuations joined) that pipes curl or wget, through any
//     other commands of the pipe, into sh, bash, zsh, dash, ksh or ash, or
//     runs a shell on a download through $( ) or <( ).
//   - dockerfile-secret-variable: an ARG or ENV whose name holds PASSWORD,
//     SECRET, TOKEN, API_KEY or PRIVATE_KEY (without case, and not ending
//     in _FILE, _PATH or _DIR) and that is given a non-empty value. The
//     finding names the variable and the line; the value is never read
//     past the check that it is not empty, and goes nowhere.
//
// # GitHub Actions workflows
//
// Files ending in .yml or .yaml directly inside a .github/workflows
// folder, at any depth of the scan root, are read. YAML is parsed with
// github.com/goccy/go-yaml into its syntax tree, which the engine walks
// itself. A file must be one YAML document whose top is a mapping with a
// jobs mapping. The parser refuses duplicate keys. The engine refuses, and
// fails on: a second document, a tag (!!binary, !custom), a merge key
// (<<, which GitHub Actions does not support), a complex key, an alias
// to an anchor not defined before it, a tree deeper than 64 levels, a
// line indented with a tab or more than 1024 spaces, more than 64 block
// sequences opened on one line, and a file nested more than 64 brackets
// deep, checked before the parser sees the file. A panic in the parser
// fails the engine too. Aliases are not copied: the tree shares the
// anchored node. Once aliases are expanded, a tree over one million nodes,
// over four times the file's size (at least 1 MiB) in scalar text, or
// deeper than 64 levels fails with its own error, so an alias bomb fails
// fast and in bounded memory. Each check runs once per node, however
// many aliases name it; a file gives at most 1000 findings, the most
// severe kept and the rest counted as capped. A finding reached through
// an alias has the line where the alias is used. The checks stop when
// the run is canceled. Its checks:
//
//   - workflow-unpinned-action: a uses: of an action or reusable workflow
//     outside the actions and github organisations whose ref is not a full
//     40-character commit SHA. Local (./) and docker:// uses are not
//     reported.
//   - workflow-pr-target-checkout: a workflow on pull_request_target with
//     a step that checks out the pull request's head (actions/checkout
//     with a ref of the head, or a run: that fetches it).
//   - workflow-default-permissions: a job with no permissions where the
//     workflow sets none either, and every permissions: write-all.
//   - workflow-script-injection: a run: script, or an actions/github-script
//     script:, with an expression of event text an outsider controls:
//     titles, bodies, commit messages, labels, branch names and head refs,
//     in dot or index syntax (github['event']['issue']['title']), and
//     toJSON of an event object, and an env value set from such text at
//     the workflow, job or step level and used as ${{ env.NAME }}. An
//     expression is read from its "${{" to the "}}" that closes it, across
//     lines, and a "}}" inside one of its quoted strings does not close
//     it. "$NAME" in the script is the safe pattern and is not reported.
//     An env name is looked up without case, as expressions do; only a key
//     of the exact case clears a taint. Each env scope points to the one
//     around it instead of copying it, and an env: mapping with more than
//     1000 keys fails with the budget error. Not tracked: inputs of
//     workflow_call and workflow_dispatch, outputs of steps and needs,
//     and a matrix built with fromJSON.
//   - workflow-secrets-inherit: a job that calls a reusable workflow with
//     secrets: inherit.
//   - workflow-self-hosted-runner-on-pr: a job whose runs-on names
//     self-hosted, in any case, in a workflow on pull_request or
//     pull_request_target. A runs-on from a matrix value or an
//     expression, and a runner group without labels, are not covered.
//
// # GitLab CI
//
// Read are every .gitlab-ci.yml, where a pipeline starts, every other file
// ending in .gitlab-ci.yml, and the files of the repository they include:
// include and include:local, with * and **, and the same under trigger,
// which starts a child pipeline. The repository begins at the nearest folder
// with a .git, else at the scan root when it has a .gitlab-ci.yml, else at
// the folder of the file. A path never leads out of the scan root.
//
// Counted as unsupported, which fails the default gate: a file that does not
// parse, an include that names no file, has a variable in its path or is a
// pattern over 1024 characters, files past the 150 of one pipeline, child
// pipelines past about a thousand, a pipeline with no job of its own whose
// include is not read, and a child pipeline that is wholly elsewhere. At most 4 MiB of GitLab files are read in one scan;
// the rest is counted as too large. Every include that is not read has a
// finding. Templates of GitLab itself are the exception: they are not read
// and not told.
//
// The YAML reader is the one above with what GitLab adds: merge keys, read
// as Ruby reads them (they replace keys before them, not after), the tag
// !reference, a key given twice (the last counts), and a first document with
// spec. The limits are the same; brackets are counted on tokens, so the
// colour codes in a script do not count.
//
// The checks read jobs, hidden jobs, default and the top of the file, and
// what a !reference in them points at. Each place is reported once, where it
// is written:
//
//   - gitlab-unpinned-image, gitlab-image-without-digest (info): an image or
//     a service as in a Dockerfile. Variables with a fixed value at the top
//     of the same file are filled in to judge it and are not shown; an image
//     with another variable is reported only when its tag is latest.
//   - gitlab-docker-in-docker: a service from the image docker with a dind
//     tag.
//   - gitlab-privileged-container: docker, podman or nerdctl with
//     --privileged in a script. gitlab-docker-socket: a path to docker.sock
//     in a script or in a variable, but not the socket of a rootless Docker.
//     Whether the runner itself is privileged is in its own configuration,
//     which is not here.
//   - gitlab-pipe-to-shell: as for a Dockerfile.
//   - gitlab-secret-variable: a variable with a secret's name, as for a
//     Dockerfile, and a fixed value. Left alone: a value with a $, a number,
//     a switch, words like test or changeme, and for a variable of a database
//     or a test also words like postgres or admin, which databases that live
//     as long as the job get; a name that ends in _URL, _ID, _NAME
//     and the like, which is about a secret (so a VAULT_SECRET_ID is missed);
//     SECRET_DETECTION_..., settings of GitLab; and SECRET_... set to words
//     joined by dashes, which is the name of a secret elsewhere.
//   - gitlab-prints-secret: echo, printf or printenv of a variable with a
//     secret's name, or cat of an .env file, that goes to the job log, also
//     through cat, tee, base64 and the like. gitlab-prints-all-variables:
//     env, printenv, set or export alone. The script is split into commands
//     by quotes, comments, separators, groups, blocks and redirects; it is
//     not a shell. Missed are set -x, a here-document with a secret in it that is
//     printed, and an echo inside $( ) that is printed.
//   - gitlab-debug-trace: CI_DEBUG_TRACE switched on.
//   - gitlab-deploy-from-any-branch: a job with an environment, or with
//     deploy in its name or stage, that may run for a push to a branch
//     nobody protects or for a merge request from one. Files, extends and
//     !reference are put together, then workflow:rules and rules are walked
//     in order, or only and except are read. A condition that names a branch,
//     a pattern of names, a tag or a protected ref keeps such a branch out.
//     A manual job is reported, since anyone who can push can start it. An
//     environment for one branch or merge request (review/...) is not, unless
//     its name says production, live or staging. A job of a child pipeline
//     counts only for the events its trigger job may run for. Where
//     the answer depends on something that is not here (a job from another
//     project, a variable of your own, a condition with brackets) nothing is
//     reported. Whether the branch is protected is a setting of the project.
//   - gitlab-remote-include: an include from a web address without
//     integrity, also not read. gitlab-include-not-read (info): an include
//     from another project, a component, a web address with integrity, a file
//     another job makes, or an entry cops does not know.
//
// Not checked are the steps under run.
//
// # The walk
//
// The walk does not follow symbolic links (a scan root that is a link is
// refused), skips the .git folder at the root and every node_modules
// folder, and counts files over the size limit and files that are not
// regular. Files of other CI systems (Jenkinsfile,
// azure-pipelines.yml, .circleci/config.yml, bitbucket-pipelines.yml) and
// composite actions (action.yml) count as unsupported for the workflow
// engine; other infrastructure code (*.tf, *.tf.json, Helm's Chart.yaml,
// kustomization and Compose files, YAML and JSON files that look like
// Kubernetes manifests or CloudFormation templates) for the iac engine,
// names matched without case. When an engine read no file and files of
// its kind were unsupported or skipped, it fails: zero findings there
// would look clean. When the scan root has no file of its kind at all, it
// ends ok with the count not_found at 1, so the report says so.
//
// Errors are fixed text: no path, no name, no line of a file. Findings
// come back merged by ID and sorted.
//
// # Not here
//
// Terraform, Kubernetes, Helm, CloudFormation, other CI systems, composite
// action files, Rego, the settings of a cloud account or a cluster, and the
// check command are later changes. The engine makes no network call and
// starts no other program; a test reads its imports to keep it so.
package config

import (
	"context"
	"errors"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// The engines' names in a finding and a report: one engine per kind, so
// a failure of one kind never fails the other, and each kind has its own
// counts.
const (
	NameIaC      = "iac"
	NameWorkflow = "workflow"
)

// DefaultMaxFileSize is the largest Dockerfile or workflow file read when
// Config leaves it zero, in bytes. A larger file is skipped and counted.
const DefaultMaxFileSize = 1 << 20

// Config is how an engine is set up.
type Config struct {
	// MaxFileSize is the largest file read, in bytes. Zero means
	// DefaultMaxFileSize; a negative size is refused.
	MaxFileSize int64
}

// Engine is the iac or the workflow engine. It is safe for use by several
// goroutines at once.
type Engine struct {
	kind    finding.Kind
	name    string
	maxSize int64
	err     error // a bad setting: every Run fails with it
}

// NewIaC returns the engine of the iac kind: Dockerfiles.
func NewIaC(cfg Config) *Engine { return newEngine(finding.KindIaC, NameIaC, cfg) }

// NewWorkflow returns the engine of the workflow kind: GitHub Actions
// workflow files.
func NewWorkflow(cfg Config) *Engine { return newEngine(finding.KindWorkflow, NameWorkflow, cfg) }

// newEngine does not fail: a bad setting makes every Run return the error,
// so the runner reports the engine failed and never clean.
func newEngine(kind finding.Kind, name string, cfg Config) *Engine {
	e := &Engine{kind: kind, name: name, maxSize: cfg.MaxFileSize}
	if cfg.MaxFileSize < 0 {
		e.err = errors.New("config engine: the file size limit is negative")
	}
	if e.maxSize == 0 {
		e.maxSize = DefaultMaxFileSize
	}
	return e
}

// Spec says the engine's one kind, checked offline.
func (e *Engine) Spec() engine.Spec {
	return engine.Spec{Name: e.name, Kinds: []finding.Kind{e.kind}}
}

// Run scans t.Root and returns the findings and the Summary as counts.
func (e *Engine) Run(ctx context.Context, t engine.Target) (engine.Result, error) {
	fs, sum, err := e.Scan(ctx, t.Root)
	if err != nil {
		return engine.Result{}, err
	}
	return engine.Result{Findings: fs, Counts: sum.counts()}, nil
}

// Summary counts what a scan read and skipped. It holds numbers only.
type Summary struct {
	Files       int `json:"files"`       // files read
	TooLarge    int `json:"too_large"`   // files over the size limit, not read
	NotRegular  int `json:"not_regular"` // links, devices and the like, not read
	Unsupported int `json:"unsupported"` // files of the kind not read yet
	Capped      int `json:"capped"`      // findings over the cap of one file, not reported
	NotFound    int `json:"not_found"`   // 1 when the scan root has no file of the kind at all
}

// counts are the Summary as the run report's counts; a zero is left out.
func (s Summary) counts() map[engine.Count]int {
	all := map[engine.Count]int{
		engine.CountFiles: s.Files, engine.CountTooLarge: s.TooLarge,
		engine.CountNotRegular: s.NotRegular, engine.CountUnsupported: s.Unsupported,
		engine.CountCapped: s.Capped, engine.CountNotFound: s.NotFound,
	}
	out := map[engine.Count]int{}
	for c, n := range all {
		if n > 0 {
			out[c] = n
		}
	}
	return out
}
