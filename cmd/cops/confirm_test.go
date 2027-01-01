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

func TestTypedShowsTheQuestionAndWhatToType(t *testing.T) {
	var shown strings.Builder
	if !typed(strings.NewReader("example.com\n"), &shown, "example.com", "May it?") {
		t.Error("the host name was typed, and the answer is no")
	}
	if want := "May it?\nType the host name to go on: "; shown.String() != want {
		t.Errorf("shown %q, want %q", shown.String(), want)
	}
}

// Nobody said yes to a question that was not shown.
func TestTypedIsNoWhenTheQuestionCannotBeShown(t *testing.T) {
	r, w := io.Pipe()
	r.Close() // every write to w fails
	if typed(strings.NewReader("example.com\n"), w, "example.com", "May it?") {
		t.Error("the question was not shown, and the answer is yes")
	}
}
