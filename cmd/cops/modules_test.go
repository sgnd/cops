package main

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// linkedModules are the modules of others in the cops binary. None of them
// sends anything anywhere. Before you add one, read what it does with the
// network: cops has no telemetry, its own or a library's.
var linkedModules = []string{
	"github.com/BurntSushi/toml",
	"github.com/goccy/go-yaml",
	"golang.org/x/mod",
}

// A new module in the binary fails here until a person adds it above, also
// one that only another module brings in.
func TestCopsLinksOnlyTheModulesListed(t *testing.T) {
	b, err := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	got := strings.Fields(string(b))
	slices.Sort(got)
	got = slices.Compact(got)
	if !slices.Equal(got, linkedModules) {
		t.Errorf("cops links the modules %v, and the list in this file is %v", got, linkedModules)
	}
}
