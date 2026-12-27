package cli

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

func TestParseChangedList(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{
			name: "plain paths, one per line",
			in:   "a.go\ndir/b.txt\n",
			want: []string{"a.go", "dir/b.txt"},
		},
		{
			name: "blank lines and comments are skipped",
			in:   "a.go\n\n# a note\n   \nb.go\n",
			want: []string{"a.go", "b.go"},
		},
		{
			name: "surrounding spaces are trimmed",
			in:   "  a.go  \n\tb.go\n",
			want: []string{"a.go", "b.go"},
		},
		{
			name: "a path is cleaned",
			in:   "dir/../a.go\n./b.go\n",
			want: []string{"a.go", "b.go"},
		},
		{
			name: "duplicates collapse",
			in:   "a.go\na.go\n./a.go\n",
			want: []string{"a.go"},
		},
		{
			name: "paths outside the scan root are dropped",
			in:   "../secret.txt\n/etc/passwd\na.go\n",
			want: []string{"a.go"},
		},
		{
			name: "the root itself is not a changed file",
			in:   ".\na.go\n",
			want: []string{"a.go"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseChangedList(strings.NewReader(tt.in))
			if err != nil {
				t.Fatalf("parseChangedList: %v", err)
			}
			keys := make([]string, 0, len(got))
			for k := range got {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			slices.Sort(tt.want)
			if !slices.Equal(keys, tt.want) {
				t.Errorf("parseChangedList(%q) = %v, want %v", tt.in, keys, tt.want)
			}
		})
	}
}

func TestParseChangedListTooMany(t *testing.T) {
	const limit = 3
	var b strings.Builder
	for i := 0; i < limit+1; i++ {
		b.WriteString("dir/file")
		b.WriteByte(byte('a' + i))
		b.WriteString(".go\n")
	}
	if _, err := parseChangedListN(strings.NewReader(b.String()), limit); err == nil {
		t.Fatalf("parseChangedListN accepted more than %d paths, want an error", limit)
	}
	// At the limit it is accepted.
	var ok strings.Builder
	for i := 0; i < limit; i++ {
		ok.WriteString("dir/file")
		ok.WriteByte(byte('a' + i))
		ok.WriteString(".go\n")
	}
	if _, err := parseChangedListN(strings.NewReader(ok.String()), limit); err != nil {
		t.Fatalf("parseChangedListN refused %d paths at the limit: %v", limit, err)
	}
}

func TestKeepChanged(t *testing.T) {
	changed := map[string]bool{
		"a.go":          true,
		"pkg/dir/b.txt": true,
		"go.mod":        true,
	}
	fs := []finding.Finding{
		{Title: "in a.go", Locations: []finding.Location{{File: "a.go", Line: 3}}},
		{Title: "in nested, OS-separated place", Locations: []finding.Location{{File: filepath.FromSlash("pkg/dir/b.txt")}}},
		{Title: "lockfile dependency", Locations: []finding.Location{{File: "go.mod", Package: "example.com/x", Version: "1.2.3"}}},
		{Title: "outside the diff", Locations: []finding.Location{{File: "other/c.go", Line: 9}}},
		{Title: "one of several places changed", Locations: []finding.Location{{File: "untouched.go"}, {File: "a.go"}}},
		{Title: "no file location", Locations: []finding.Location{{URL: "https://example.com"}}},
	}

	got := keepChanged(fs, changed)

	var titles []string
	for _, f := range got {
		titles = append(titles, f.Title)
	}
	slices.Sort(titles)
	want := []string{
		"in a.go",
		"in nested, OS-separated place",
		"lockfile dependency",
		"one of several places changed",
	}
	slices.Sort(want)
	if !slices.Equal(titles, want) {
		t.Errorf("keepChanged kept %v, want %v", titles, want)
	}
}

func TestKeepChangedEmptySetKeepsNothing(t *testing.T) {
	fs := []finding.Finding{{Title: "x", Locations: []finding.Location{{File: "a.go"}}}}
	if got := keepChanged(fs, map[string]bool{}); len(got) != 0 {
		t.Errorf("keepChanged with an empty set kept %d findings, want 0", len(got))
	}
}
