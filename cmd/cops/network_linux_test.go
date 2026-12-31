//go:build amd64 || arm64

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// A blue check of every kind opens no socket, so it dials nothing and asks no
// name server. The kernel holds the built cops to it: a socket call stops the
// program, whichever package makes it (see TestHelperWithoutSockets).
func TestBlueCheckOpensNoSocket(t *testing.T) {
	if testing.Short() {
		t.Skip("builds cops")
	}
	bin := buildCops(t, "")

	// The ban works: a red check of this machine opens a connection.
	if stdout, stderr := withoutSockets(t, bin, "red", "check", "127.0.0.1"); stdout != "" || !strings.Contains(stderr, "SIGSYS") {
		t.Fatalf("a red check was not stopped at its first socket, so this test proves nothing\nstdout: %s\nstderr: %s", stdout, stderr)
	}

	// One finding for each kind, so each engine does its whole work.
	root, advisories := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"app.env":                  "T=gh" + "p_" + "FAKEtestTOKENnotREAL" + strings.Repeat("Z", 16) + "\n",
		"go.mod":                   "module m\n\ngo 1.21\n\nrequire example.com/x v0.9.0\n",
		"Dockerfile":               "FROM alpine:latest\nRUN echo hi\n",
		".github/workflows/ci.yml": "on: push\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: fake-org/fake-action@v1\n",
	} {
		write(t, filepath.Join(root, filepath.FromSlash(name)), []byte(content), 0o644)
	}
	write(t, filepath.Join(advisories, "a.json"), []byte(`{"id":"GO-1","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"example.com/x"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]}]}`), 0o644)
	for _, args := range [][]string{
		{"init", "-q"}, {"add", "-A"},
		{"-c", "user.name=a", "-c", "user.email=a@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "first"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, b)
		}
	}

	kinds, found := blueAnswer(t, bin, root, "--history", "--advisories", advisories)
	if len(kinds) == 0 {
		t.Error("no kind was checked")
	}
	for kind, status := range kinds {
		if status != "ok" || !slices.Contains(found, kind) {
			t.Errorf("%s is %s, with findings of %v; want it ok with a finding: give the fixture something for it", kind, status, found)
		}
	}

	// Without advisory data the package check is skipped; it fetches none.
	if kinds, _ := blueAnswer(t, bin, root); kinds["dependency"] != "skipped" {
		t.Errorf("without advisory data the kinds are %v, want dependency skipped", kinds)
	}
}

// blueAnswer runs a blue check without sockets and returns the status of each
// kind and the kinds that have a finding.
func blueAnswer(t *testing.T, bin string, args ...string) (kinds map[string]string, found []string) {
	t.Helper()
	stdout, stderr := withoutSockets(t, bin, append([]string{"blue", "check"}, args...)...)
	var e struct {
		OK   bool
		Data struct {
			Kinds    []struct{ Kind, Status string }
			Findings []struct{ Kind string }
		}
	}
	if err := json.Unmarshal([]byte(stdout), &e); err != nil || !e.OK {
		t.Fatalf("cops blue check %v gave no answer; SIGSYS below means it opened a socket\nstdout: %s\nstderr: %s", args, stdout, stderr)
	}
	kinds = map[string]string{}
	for _, k := range e.Data.Kinds {
		kinds[k.Kind] = k.Status
	}
	for _, f := range e.Data.Findings {
		found = append(found, f.Kind)
	}
	return kinds, found
}

const helperEnv = "COPS_TEST_WITHOUT_SOCKETS"

// withoutSockets runs a program that may not open a socket, with a cops
// folder of its own. The exit code is left out: a check with findings has one.
func withoutSockets(t *testing.T, program string, args ...string) (stdout, stderr string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, append([]string{"-test.run=^TestHelperWithoutSockets$", "--", program}, args...)...)
	cmd.Env = append(os.Environ(), helperEnv+"=1", "COPS_HOME="+t.TempDir())
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	_ = cmd.Run() // the caller reads the answer
	return o.String(), e.String()
}

// TestHelperWithoutSockets is no test of its own: withoutSockets starts it in
// a new process, which forbids itself the socket call and then becomes the
// program it was given. The ban (a seccomp filter) outlives that. The kernel
// answers a socket call with SIGSYS, on which a Go program ends and prints
// the calls that led there.
func TestHelperWithoutSockets(t *testing.T) {
	if os.Getenv(helperEnv) == "" {
		t.Skip("withoutSockets starts it")
	}
	const (
		prSetNoNewPrivs   = 38
		seccompModeFilter = 2
		seccompRetTrap    = 0x00030000
		seccompRetAllow   = 0x7fff0000
	)
	filter := []syscall.SockFilter{
		{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: 0}, // the number of the call
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: syscall.SYS_SOCKET, Jt: 0, Jf: 1},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: seccompRetTrap},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: seccompRetAllow},
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	runtime.LockOSThread() // the filter is this thread's, and so must the exec be
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		t.Fatalf("no_new_privs: %v", errno)
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, syscall.PR_SET_SECCOMP, seccompModeFilter, uintptr(unsafe.Pointer(&prog)), 0, 0, 0); errno != 0 {
		t.Fatalf("seccomp: %v", errno)
	}
	t.Fatalf("exec: %v", syscall.Exec(flag.Arg(0), flag.Args(), os.Environ()))
}
