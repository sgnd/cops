package main

import (
	"io"
	"strings"
	"testing"
)

func TestTypedTakesTheExactHostOnly(t *testing.T) {
	for in, want := range map[string]bool{
		"example.com\n": true, "  example.com \r\n": true,
		"example.com": false, "y\n": false, "yes\n": false, "\n": false, "": false,
		"example.co\n": false, "EXAMPLE.com\n": false,
		strings.Repeat(" ", 2000) + "example.com\n": false,
	} {
		if got := typed(strings.NewReader(in), io.Discard, "example.com", "q"); got != want {
			t.Errorf("typed %.20q = %v, want %v", in, got, want)
		}
	}
	if typed(strings.NewReader("\n"), io.Discard, "", "q") {
		t.Error("an empty host was confirmed by an empty line")
	}
}
