package cli

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/engine/exposure"
	"github.com/sgnd/cops/internal/engine/web"
	"github.com/sgnd/cops/internal/finding"
)

// The blue check explains allowed and not_found, to a person and in the
// JSON, and only when they are there.
func TestBlueCheckExplainsItsCounts(t *testing.T) {
	const allowed, notFound = "secret: allowed 1 counts", "iac: not_found means"
	odd := tree(t, map[string]string{"conf.py": "password = \"placeholder-Qz7Rk2Wm9Lp4\"\n"})
	plain := tree(t, map[string]string{"Dockerfile": "FROM scratch\n"})
	for _, agent := range []bool{true, false} {
		got := run(t, agent, "blue", "check", odd, "--only", "secret,iac").stdout
		for _, want := range []string{allowed, notFound} {
			if !strings.Contains(got, want) {
				t.Errorf("agent %v: the answer lacks %q:\n%s", agent, want, got)
			}
		}
		got = run(t, agent, "blue", "check", plain, "--only", "secret,iac").stdout
		if strings.Contains(got, "allowed") || strings.Contains(got, "not_found") {
			t.Errorf("agent %v: a count that is not there is explained:\n%s", agent, got)
		}
	}
}

// The red check names every port it asked.
func TestRedCheckNamesThePortsItAsked(t *testing.T) {
	var ports []string
	for _, p := range exposure.Ports() {
		ports = append(ports, strconv.Itoa(p))
	}
	for _, agent := range []bool{true, false} {
		got := run(t, agent, "red", "check", "127.0.0.1").stdout
		for _, want := range []string{" ports: " + strings.Join(ports, ", "), "web, tls: ", " to port 443"} {
			if !strings.Contains(got, want) {
				t.Errorf("agent %v: the answer lacks %q:\n%s", agent, want, got)
			}
		}
	}
}

// More connections than ports are explained; one for each port needs no
// reason. The requests a template adds to a kind are not counted as the
// engine's.
func TestCountNotesOfARedCheck(t *testing.T) {
	kind := func(k finding.Kind, name string, n int) engine.KindReport {
		return engine.KindReport{Kind: k, Status: engine.StatusOK, Counts: map[engine.Count]int{engine.CountRequests: n + 5},
			Engines: []engine.EngineReport{
				{Name: name, Status: engine.StatusOK, Counts: map[engine.Count]int{engine.CountRequests: n}},
				{Name: "template", Status: engine.StatusOK, Counts: map[engine.Count]int{engine.CountRequests: 5}},
			}}
	}
	n := len(exposure.Ports())
	one, two := countNotes([]engine.KindReport{kind(finding.KindService, exposure.Name, n)}), countNotes([]engine.KindReport{kind(finding.KindService, exposure.Name, 2*n)})
	if len(one) != 1 || !strings.HasPrefix(one[0], "service: "+strconv.Itoa(n)+" connections to ") || strings.Contains(one[0], "every address") {
		t.Errorf("one address: %q", one)
	}
	if len(two) != 1 || !strings.HasPrefix(two[0], "service: "+strconv.Itoa(2*n)+" connections to ") || !strings.Contains(two[0], "every address") {
		t.Errorf("two addresses: %q", two)
	}
	got := countNotes([]engine.KindReport{kind(finding.KindWeb, web.Name, 1)})
	if !slices.Equal(got, []string{"web: 1 connection to port 443"}) {
		t.Errorf("web alone: %q", got)
	}
	got = countNotes([]engine.KindReport{kind(finding.KindWeb, web.Name, 4), kind(finding.KindTLS, web.Name, 4)})
	if len(got) != 1 || !strings.HasPrefix(got[0], "web, tls: 4 connections to port 443; one check does both") {
		t.Errorf("web and tls: %q", got)
	}
}
