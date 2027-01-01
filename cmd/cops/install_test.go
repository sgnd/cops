package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The tests below run install.sh as a person would, with sh, against a
// release folder on disk. A fake curl first in PATH serves
// https://github.com/sgnd/cops/releases/PATH from that folder and logs each
// address; a fake uname names the platform. Nothing goes to the network.

const releases = "https://github.com/sgnd/cops/releases/"

// api is where install.sh asks for the newest release (prereleases
// included) when there is no full release yet.
const api = "https://api.github.com/repos/sgnd/cops/releases"

// fakeCurl answers as curl -o FILE URL does: the file, or exit 22 (what
// curl -f gives for a 404). It also serves the releases API from
// $FAKE_SITE/api-releases.json, printed to stdout as the real API would.
// With -w it prints the status and the last address of a 404. When
// $FAKE_ANSWER is set, the first download fails: curl -w prints that, and
// the exit code is $FAKE_EXIT.
const fakeCurl = `#!/bin/sh
echo "$*" >>"$FAKE_ARGS"
out= url= w=
while [ $# -gt 0 ]; do
  case "$1" in
    -w) w=1; shift 2 ;;
    -o) out=$2; shift 2 ;;
    *) url=$1; shift ;;
  esac
done
echo "$url" >>"$FAKE_LOG"
case "$url" in
  ` + api + `*)
    [ -f "$FAKE_SITE/api-releases.json" ] || exit 22
    cat "$FAKE_SITE/api-releases.json" ;;
  ` + releases + `*)
    p=${url#` + releases + `}
    if [ -n "${FAKE_ANSWER:-}" ] && [ "${p#latest/}" != "$p" ]; then
      [ -z "$w" ] || printf '%s' "$FAKE_ANSWER"
      exit "$FAKE_EXIT"
    fi
    if [ ! -f "$FAKE_SITE/$p" ]; then
      [ -z "$w" ] || printf '%s' "404 $url"
      exit 22
    fi
    cp "$FAKE_SITE/$p" "$out" ;;
  *) exit 6 ;;
esac
`

const fakeUname = `#!/bin/sh
case "$1" in
  -s) echo "$FAKE_OS" ;;
  -m) echo "$FAKE_ARCH" ;;
esac
`

// archive is a release archive as make dist packs it: the program and the
// licence, under ./
func archive(t *testing.T, program string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, f := range []struct {
		name, body string
		mode       int64
	}{{"./cops", program, 0o755}, {"./LICENSE", "licence text\n", 0o644}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: f.mode, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// release writes one release into site/dir: the archives named, and a
// checksums.txt in the form sha256sum writes, with a line for each archive
// and one for the Windows zip. withAttestation adds the files a release
// with a signature and an attestation bundle would hold beside them.
func release(t *testing.T, site, dir string, archives map[string][]byte, withAttestation bool) {
	t.Helper()
	d := filepath.Join(site, dir)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	sums := sum([]byte("zip")) + "  cops_windows_amd64.zip\n"
	for name, b := range archives {
		write(t, filepath.Join(d, name), b, 0o644)
		sums += sum(b) + "  " + name + "\n"
	}
	write(t, filepath.Join(d, "checksums.txt"), []byte(sums), 0o644)
	if withAttestation {
		write(t, filepath.Join(d, "checksums.txt.sig"), []byte("signature\n"), 0o644)
		write(t, filepath.Join(d, "attestation.sigstore.json"), []byte("{}\n"), 0o644)
	}
}

func write(t *testing.T, path string, b []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, b, mode); err != nil {
		t.Fatal(err)
	}
}

type install struct {
	code           int
	stdout, stderr string
	fetched        []string // the addresses asked for, in order
	home           string
}

// runInstall runs install.sh with sh on the platform goos/goarch (as
// uname names them), the site served by the fake curl, and env added.
func runInstall(t *testing.T, site, unameS, unameM string, env ...string) install {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("install.sh is for Linux and macOS")
	}
	script, err := filepath.Abs("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "fakebin")
	home := filepath.Join(tmp, "home")
	scratch := filepath.Join(tmp, "scratch")
	for _, d := range []string{bin, home, scratch} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(bin, "curl"), []byte(fakeCurl), 0o755)
	write(t, filepath.Join(bin, "uname"), []byte(fakeUname), 0o755)
	log := filepath.Join(tmp, "fetched")
	cmd := exec.Command("sh", script)
	cmd.Env = append([]string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + home, "TMPDIR=" + scratch,
		"FAKE_SITE=" + site, "FAKE_LOG=" + log, "FAKE_ARGS=" + filepath.Join(tmp, "args"), "FAKE_OS=" + unameS, "FAKE_ARCH=" + unameM,
	}, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("sh install.sh: %v", err)
		}
		code = ee.ExitCode()
	}
	var fetched []string
	if b, err := os.ReadFile(log); err == nil {
		fetched = strings.Fields(string(b))
	}
	// the script leaves nothing in TMPDIR, whether it installed or not
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Errorf("install.sh left %d entries in TMPDIR", len(left))
	}
	return install{code, stdout.String(), stderr.String(), fetched, home}
}

func installed(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// The newest release installs into ~/.local/bin when the archive matches
// checksums.txt, whether or not the release has an attestation or a
// signature beside it: the script fetches the archive and checksums.txt
// only, and prints the gh attestation verify line for those who want to
// check the provenance.
func TestInstallLatestWithAndWithoutAttestation(t *testing.T) {
	for _, withAttestation := range []bool{true, false} {
		site := t.TempDir()
		program := "#!/bin/sh\necho cops v1.2.3\n"
		release(t, site, "latest/download", map[string][]byte{"cops_linux_amd64.tar.gz": archive(t, program)}, withAttestation)
		r := runInstall(t, site, "Linux", "x86_64")
		if r.code != 0 {
			t.Fatalf("attestation %v: exit %d, stderr %q", withAttestation, r.code, r.stderr)
		}
		dest := filepath.Join(r.home, ".local", "bin", "cops")
		if got := installed(t, dest); got != program {
			t.Errorf("attestation %v: installed %q, want the program from the archive", withAttestation, got)
		}
		if fi, err := os.Stat(dest); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("attestation %v: %s mode %v (%v), want 0755", withAttestation, dest, fi.Mode(), err)
		}
		want := []string{releases + "latest/download/cops_linux_amd64.tar.gz", releases + "latest/download/checksums.txt"}
		if strings.Join(r.fetched, " ") != strings.Join(want, " ") {
			t.Errorf("attestation %v: fetched %q, want only %q", withAttestation, r.fetched, want)
		}
		// A full release at releases/latest: the API is never asked (the two
		// fetches above are all), and nothing announces a prerelease.
		if strings.Contains(r.stderr, "No stable release yet") {
			t.Errorf("attestation %v: stderr announces a prerelease: %q", withAttestation, r.stderr)
		}
		verify := "gh attestation verify cops_linux_amd64.tar.gz --repo sgnd/cops --signer-workflow sgnd/cops/.github/workflows/release.yml"
		if !strings.Contains(r.stdout, verify) {
			t.Errorf("attestation %v: stdout does not print %q:\n%s", withAttestation, verify, r.stdout)
		}
	}
}

// The last line of the installer names the first steps of the README, in the
// same order.
func TestInstallEndsWithTheFirstSteps(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	// A checkout on Windows may end its lines in CR LF.
	_, section, _ := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n## First steps\n\n```sh\n")
	block, _, ok := strings.Cut(section, "\n```\n")
	if !ok {
		t.Fatal("README.md has no code block at the top of First steps")
	}
	var steps []string
	for _, l := range strings.Split(block, "\n") {
		command, _, _ := strings.Cut(l, "#")
		steps = append(steps, strings.TrimSpace(command))
	}
	if want := "cops version, cops update --data, cops blue check"; strings.Join(steps, ", ") != want {
		t.Errorf("the first steps of the README are %q, want %q", steps, want)
	}

	site := t.TempDir()
	release(t, site, "latest/download", map[string][]byte{"cops_linux_amd64.tar.gz": archive(t, "#!/bin/sh\necho cops\n")}, false)
	r := runInstall(t, site, "Linux", "x86_64")
	if want := "\nNext: " + strings.Join(steps, ", then ") + " in a folder you want to check.\n"; r.code != 0 || !strings.HasSuffix(r.stdout, want) {
		t.Errorf("exit %d, want the last line %q:\n%s", r.code, want, r.stdout)
	}
}

// COPS_VERSION names a release, with or without the v; uname's names map
// to the archive's (Darwin arm64 to darwin_arm64). COPS_INSTALL_DIR picks
// the folder, which is made when missing.
func TestInstallNamedVersionIntoAFolder(t *testing.T) {
	site := t.TempDir()
	program := "#!/bin/sh\necho cops v1.2.3\n"
	release(t, site, "download/v1.2.3", map[string][]byte{"cops_darwin_arm64.tar.gz": archive(t, program)}, false)
	dir := filepath.Join(t.TempDir(), "tools", "bin")
	r := runInstall(t, site, "Darwin", "arm64", "COPS_VERSION=1.2.3", "COPS_INSTALL_DIR="+dir)
	if r.code != 0 {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if got := installed(t, filepath.Join(dir, "cops")); got != program {
		t.Errorf("installed %q, want the program of v1.2.3", got)
	}
	if len(r.fetched) == 0 || r.fetched[0] != releases+"download/v1.2.3/cops_darwin_arm64.tar.gz" {
		t.Errorf("fetched %q, want the darwin arm64 archive of v1.2.3 first", r.fetched)
	}
}

// With no COPS_VERSION and no full release, install.sh installs the newest
// prerelease: releases/latest/download 404s, so it asks the API for the
// newest tag, installs that release and prints a one-line notice.
func TestInstallNewestPrerelease(t *testing.T) {
	site := t.TempDir()
	program := "#!/bin/sh\necho cops v1.0.0-rc.7\n"
	release(t, site, "download/v1.0.0-rc.7", map[string][]byte{"cops_linux_amd64.tar.gz": archive(t, program)}, false)
	write(t, filepath.Join(site, "api-releases.json"), []byte(`[{"tag_name": "v1.0.0-rc.7"}]`+"\n"), 0o644)
	r := runInstall(t, site, "Linux", "x86_64")
	if r.code != 0 {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	dest := filepath.Join(r.home, ".local", "bin", "cops")
	if got := installed(t, dest); got != program {
		t.Errorf("installed %q, want the prerelease program", got)
	}
	notice := "No stable release yet, installing v1.0.0-rc.7, a release candidate."
	if !strings.Contains(r.stderr, notice) {
		t.Errorf("stderr %q, want it to say %q", r.stderr, notice)
	}
	wantArchive := releases + "download/v1.0.0-rc.7/cops_linux_amd64.tar.gz"
	hitArchive, hitAPI := false, false
	for _, u := range r.fetched {
		if u == wantArchive {
			hitArchive = true
		}
		if strings.HasPrefix(u, api) {
			hitAPI = true
		}
	}
	if !hitArchive {
		t.Errorf("fetched %q, want the prerelease archive %q", r.fetched, wantArchive)
	}
	if !hitAPI {
		t.Errorf("fetched %q, want the releases API to be asked", r.fetched)
	}
}

// Only the 404 that means there is no full release leads to a release
// candidate (TestInstallNewestPrerelease). After any other failure of the first
// download the script stops with the reason, does not ask for a candidate and
// installs nothing, though there is one here.
func TestInstallTakesNoCandidateAfterAnotherFailure(t *testing.T) {
	const name = "cops_linux_amd64.tar.gz"
	for _, tt := range []struct{ name, answer, exit, stderr string }{
		{"no answer", "000 " + releases + "latest/download/" + name, "6", "failed (HTTP status 000;"},
		{"a server error", "503 " + releases + "latest/download/" + name, "22", "failed (HTTP status 503;"},
		{"a download that broke off", "200 https://files.example.invalid/x", "18", "failed (HTTP status 200;"},
		{"a 404 of the host that serves the files", "404 https://files.example.invalid/x", "22", "failed (HTTP status 404;"},
		{"a full release without the file", "404 " + releases + "download/v1.2.3/" + name, "22", "The newest release has no " + name},
	} {
		t.Run(tt.name, func(t *testing.T) {
			site := t.TempDir()
			release(t, site, "download/v1.3.0-rc.1", map[string][]byte{name: archive(t, "#!/bin/sh\necho candidate\n")}, false)
			write(t, filepath.Join(site, "api-releases.json"), []byte(`[{"tag_name": "v1.3.0-rc.1"}]`+"\n"), 0o644)
			r := runInstall(t, site, "Linux", "x86_64", "FAKE_ANSWER="+tt.answer, "FAKE_EXIT="+tt.exit)
			if r.code != 1 || !strings.Contains(r.stderr, tt.stderr) || !strings.Contains(r.stderr, "nothing was installed") {
				t.Errorf("exit %d, stderr %q, want exit 1 and %q", r.code, r.stderr, tt.stderr)
			}
			if want := releases + "latest/download/" + name; strings.Join(r.fetched, " ") != want {
				t.Errorf("fetched %q, want only %q", r.fetched, want)
			}
			if got := installed(t, filepath.Join(r.home, ".local", "bin", "cops")); got != "" {
				t.Errorf("installed %q, want nothing", got)
			}
		})
	}
}

// Each refusal leaves the cops already installed as it was.
func TestInstallRefuses(t *testing.T) {
	good := archive(t, "#!/bin/sh\necho new\n")
	const name = "cops_linux_amd64.tar.gz"
	latest := func(site string) string { return filepath.Join(site, "latest", "download") }
	for _, tt := range []struct {
		name           string
		setup          func(site string)
		unameS, ver    string
		stderr         string
		fetchesNothing bool
	}{
		{name: "archive changed after checksums.txt was written", unameS: "Linux", stderr: "does not match checksums.txt",
			setup: func(site string) {
				release(t, site, "latest/download", map[string][]byte{name: good}, false)
				write(t, filepath.Join(latest(site), name), append(append([]byte{}, good...), 'x'), 0o644)
			}},
		{name: "no archive for this platform", unameS: "Linux", stderr: "Could not download",
			setup: func(site string) {
				release(t, site, "latest/download", map[string][]byte{"cops_darwin_amd64.tar.gz": good}, false)
			}},
		{name: "no line in checksums.txt", unameS: "Linux", stderr: "has no line for " + name,
			setup: func(site string) {
				release(t, site, "latest/download", map[string][]byte{"cops_darwin_amd64.tar.gz": good}, false)
				write(t, filepath.Join(latest(site), name), good, 0o644)
			}},
		{name: "no checksums.txt", unameS: "Linux", stderr: "Could not download",
			setup: func(site string) {
				release(t, site, "latest/download", map[string][]byte{name: good}, false)
				os.Remove(filepath.Join(latest(site), "checksums.txt"))
			}},
		{name: "a version that is not one", unameS: "Linux", ver: "v1;rm", stderr: "is not a cops version", fetchesNothing: true,
			setup: func(site string) { release(t, site, "latest/download", map[string][]byte{name: good}, false) }},
		{name: "Windows", unameS: "MINGW64_NT-10.0", stderr: "cops_windows_amd64.zip", fetchesNothing: true,
			setup: func(site string) { release(t, site, "latest/download", map[string][]byte{name: good}, false) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			site := t.TempDir()
			tt.setup(site)
			dir := t.TempDir()
			const old = "#!/bin/sh\necho old\n"
			write(t, filepath.Join(dir, "cops"), []byte(old), 0o755)
			env := []string{"COPS_INSTALL_DIR=" + dir}
			if tt.ver != "" {
				env = append(env, "COPS_VERSION="+tt.ver)
			}
			r := runInstall(t, site, tt.unameS, "x86_64", env...)
			if r.code == 0 {
				t.Fatalf("exit 0, want a refusal; stdout %q", r.stdout)
			}
			if !strings.Contains(r.stderr, tt.stderr) {
				t.Errorf("stderr %q, want it to say %q", r.stderr, tt.stderr)
			}
			if got := installed(t, filepath.Join(dir, "cops")); got != old {
				t.Errorf("the installed cops is now %q, want it unchanged", got)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 1 {
				t.Errorf("the folder holds %d entries, want only the old cops", len(entries))
			}
			if tt.fetchesNothing && len(r.fetched) != 0 {
				t.Errorf("fetched %q, want nothing", r.fetched)
			}
		})
	}
}

// Every download asks curl for HTTPS only, also after a redirect, so no
// archive or checksum can come over plain HTTP.
func TestInstallDownloadsOverHTTPSOnly(t *testing.T) {
	site := t.TempDir()
	release(t, site, "latest/download", map[string][]byte{"cops_linux_amd64.tar.gz": archive(t, "#!/bin/sh\necho cops\n")}, true)
	r := runInstall(t, site, "Linux", "x86_64")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(r.home), "args"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 0 {
		t.Fatal("curl was not called")
	}
	for _, l := range lines {
		for _, want := range []string{"--proto =https", "--proto-redir =https", "--tlsv1.2"} {
			if !strings.Contains(l, want) {
				t.Errorf("curl %q lacks %q", l, want)
			}
		}
	}
}
