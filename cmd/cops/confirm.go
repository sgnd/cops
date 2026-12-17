package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// confirm asks on the terminal itself, not on stdin, so a pipe cannot
// answer for the person. A program that opens a terminal of its own still
// could: a window only a person can press is a later change. Without a
// terminal device (Windows, for now) the answer is no.
func confirm(host, question string) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer tty.Close()
	return typed(tty, tty, host, question)
}

// typed says whether the next line on r is exactly host.
func typed(r io.Reader, w io.Writer, host, question string) bool {
	if _, err := fmt.Fprintf(w, "%s\nType the host name to go on: ", question); err != nil {
		return false
	}
	line, err := bufio.NewReader(io.LimitReader(r, 1024)).ReadString('\n')
	return err == nil && host != "" && strings.TrimSpace(line) == host
}
