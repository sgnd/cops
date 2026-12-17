package dependency

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCleanTitle(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"Fake flaw in a fake package", "Fake flaw in a fake package"},
		{"  two\n\nlines\tand\r\ntabs  ", "two lines and tabs"},
		{"bell\x07 and \x1b[31mescape", "bell and [31mescape"},
		{"bidi \u202Eevil\u202C and \u2066isolate\u2069", "bidi evil and isolate"},
		{"zero\u200Bwidth\u200C\u200D\u2060\uFEFF", "zerowidth"},
		{"filler \u3164\u115F here", "filler here"},
		{"bad \xff\xfe utf8", "bad utf8"},
		{"private \uE000use", "private use"},
		{"", ""},
		{"\u202E\u200B", ""},
	} {
		if got := cleanTitle(c.in); got != c.want {
			t.Errorf("cleanTitle(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	long := cleanTitle(strings.Repeat("\u00E9", 10*maxTitle))
	if n := utf8.RuneCountInString(long); n != maxTitle {
		t.Errorf("a long title has %d runes, want %d", n, maxTitle)
	}
}

func FuzzCleanTitle(f *testing.F) {
	f.Add("Fake \u202Etitle\x00")
	f.Fuzz(func(t *testing.T, s string) {
		got := cleanTitle(s)
		if !utf8.ValidString(got) || utf8.RuneCountInString(got) > maxTitle {
			t.Fatalf("cleanTitle gave %q", got)
		}
		for _, r := range got {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x202E || r == 0x200B || r == 0xFEFF {
				t.Fatalf("cleanTitle kept %U", r)
			}
		}
	})
}

func TestFixText(t *testing.T) {
	if got := fixText(ecosystemGo, "1.0.0", "1.2.3", false); got != "upgrade to v1.2.3 or later" {
		t.Errorf("go fix = %q", got)
	}
	if got := fixText(ecosystemNPM, "1.0.0", "1.2.3", false); got != "upgrade to 1.2.3 or later" {
		t.Errorf("npm fix = %q", got)
	}
	if got := fixText(ecosystemNPM, "1.0.0", "", false); !strings.HasPrefix(got, "no fixed version") {
		t.Errorf("no fix = %q", got)
	}
}
