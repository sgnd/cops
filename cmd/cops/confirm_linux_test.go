package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const confirmEnv = "COPS_TEST_CONFIRM"

// Only the terminal answers a question. Without one the answer is no, also
// when stdin holds the right words. The terminal here is a pseudo terminal
// this test makes: the one of the person who runs the tests is never opened.
func TestTypedOnTheTerminalOnly(t *testing.T) {
	t.Run("no terminal", func(t *testing.T) {
		if got := confirmed(t, "example.com\n", nil); got != "confirmed: false" {
			t.Errorf("got %q, want no: stdin is not the person", got)
		}
	})

	t.Run("terminal", func(t *testing.T) {
		person, tty := pseudoTerminal(t)
		if _, err := person.WriteString("example.com\n"); err != nil {
			t.Fatal(err)
		}
		if got := confirmed(t, "no\n", tty); got != "confirmed: true" {
			t.Errorf("got %q, want the yes typed at the terminal", got)
		}
		tty.Close()                    // the last one open, so the read below ends
		shown, _ := io.ReadAll(person) // it ends with an error, not with EOF
		if want := "May it?\r\nType the host name to go on: "; !strings.Contains(string(shown), want) {
			t.Errorf("the terminal shows %q, want %q in it", shown, want)
		}
	})
}

// confirmed runs confirm in a process of a new session, which has no terminal
// but tty, and returns the line that says what confirm answered.
func confirmed(t *testing.T, stdin string, tty *os.File) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "-test.run=^TestTypedHelper$")
	cmd.Env = append(os.Environ(), confirmEnv+"=1")
	cmd.Stdin = strings.NewReader(stdin)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if tty != nil {
		cmd.ExtraFiles = []*os.File{tty}
		cmd.SysProcAttr.Setctty, cmd.SysProcAttr.Ctty = true, 3 // the first of ExtraFiles
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("the process did not end well: %v\n%s%s", err, stdout.String(), stderr.String())
	}
	line, _, _ := strings.Cut(stdout.String(), "\n")
	return line
}

// TestTypedHelper is no test of its own: confirmed starts it in a new process.
func TestTypedHelper(t *testing.T) {
	if os.Getenv(confirmEnv) == "" {
		t.Skip("confirmed starts it")
	}
	fmt.Printf("confirmed: %v\n", confirm("example.com", "May it?"))
}

// pseudoTerminal makes a terminal: what is written to person is typed at tty.
func pseudoTerminal(t *testing.T) (person, tty *os.File) {
	t.Helper()
	person, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { person.Close() })
	var locked, number int32
	for request, value := range map[uintptr]*int32{syscall.TIOCSPTLCK: &locked, syscall.TIOCGPTN: &number} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, person.Fd(), request, uintptr(unsafe.Pointer(value))); errno != 0 {
			t.Fatalf("ioctl %#x: %v", request, errno)
		}
	}
	tty, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tty.Close() })
	return person, tty
}
