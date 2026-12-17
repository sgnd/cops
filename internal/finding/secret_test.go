package finding

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Test values only. They are fake on purpose and do not match the pattern of
// any real key, so a scanner does not take them for live secrets.
var fakeSecrets = []string{
	"AKIA-FAKE-not-a-real-key-0000",
	"fake-test-password-do-not-use-1234",
}

func newTestSecret(t *testing.T, line int, value string) Finding {
	t.Helper()
	f, err := NewSecret(testKey, "aws-access-key", "config/app.env", line, []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	f.Severity = SeverityHigh
	f.Confidence = ConfidenceMedium
	f.Engines = []string{"cops"}
	return f
}

// outputs renders f every way cops could print or store it.
func outputs(f Finding) map[string]string {
	b, _ := json.Marshal(f)
	return map[string]string{
		"json": string(b),
		"%v":   fmt.Sprintf("%v", f),
		"%+v":  fmt.Sprintf("%+v", f),
		"%#v":  fmt.Sprintf("%#v", f),
		"list": fmt.Sprintf("%v", []Finding{f}),
	}
}

// assertNoPart fails when any 6-character part of value is in an output.
func assertNoPart(t *testing.T, value string, outs map[string]string) {
	t.Helper()
	for name, out := range outs {
		for i := 0; i+6 <= len(value); i++ {
			if w := value[i : i+6]; strings.Contains(out, w) {
				t.Errorf("%s output holds %q, a part of the secret value", name, w)
				break
			}
		}
	}
}

// A secret's value is never printed or stored: a secret finding holds the
// kind, the place and a fingerprint only.
func TestSecretFindingNeverHoldsTheValue(t *testing.T) {
	for _, value := range fakeSecrets {
		f := newTestSecret(t, 12, value)
		if _, err := json.Marshal(f); err != nil {
			t.Fatalf("a secret finding from NewSecret does not marshal: %v", err)
		}
		assertNoPart(t, value, outputs(f))
	}
}

// A secret finding built or changed by hand, with the value copied into a
// field, is refused when written and never printed with the value.
func TestHandBuiltSecretFindingIsRefused(t *testing.T) {
	value := fakeSecrets[0]
	put := map[string]func(*Finding){
		"title":    func(f *Finding) { f.Title = "found " + value },
		"fix":      func(f *Finding) { f.Fix = "rotate " + value },
		"cve":      func(f *Finding) { f.CVE = value },
		"cwe":      func(f *Finding) { f.CWE = value },
		"owasp":    func(f *Finding) { f.OWASP = value },
		"engines":  func(f *Finding) { f.Engines = append(f.Engines, value) },
		"rule":     func(f *Finding) { f.Rule = value },
		"url":      func(f *Finding) { f.Locations[0].URL = "https://example.test/?k=" + value },
		"package":  func(f *Finding) { f.Locations[0].Package = value },
		"version":  func(f *Finding) { f.Locations[0].Version = value },
		"location": func(f *Finding) { f.Locations = append(f.Locations, Location{File: "a.env", URL: value}) },
		"commit":   func(f *Finding) { f.Locations = append(f.Locations, Location{File: "a.env", Commit: value}) },
	}
	for name, change := range put {
		t.Run(name, func(t *testing.T) {
			f := newTestSecret(t, 12, value)
			change(&f)
			if _, err := json.Marshal(f); err == nil {
				t.Error("a secret finding with the value in a field marshalled")
			}
			assertNoPart(t, value, outputs(f))
		})
	}
}

func TestIDRefusesASecret(t *testing.T) {
	if id, err := ID(KindSecret, "r", "a.env", fakeSecrets[0]); err == nil {
		t.Errorf("ID took a secret's content and gave %q; only NewSecret may", id)
	}
}

func TestSecretFindingHoldsKindPlaceAndFingerprint(t *testing.T) {
	f := newTestSecret(t, 12, fakeSecrets[0])
	want := []Location{{File: "config/app.env", Line: 12}}
	if f.Kind != KindSecret || f.Rule != "aws-access-key" || len(f.Locations) != 1 || f.Locations[0] != want[0] {
		t.Errorf("finding = %+v", f)
	}
	if !hex64.MatchString(f.ID) {
		t.Errorf("ID = %q, want a fingerprint", f.ID)
	}
	if f.Status != StatusNew {
		t.Errorf("status = %q, want new", f.Status)
	}
}

func TestSecretIDKeepsAcrossLinesAndTellsValuesApart(t *testing.T) {
	a := newTestSecret(t, 3, fakeSecrets[0])
	moved := newTestSecret(t, 40, fakeSecrets[0])
	other := newTestSecret(t, 3, fakeSecrets[1])
	if a.ID != moved.ID {
		t.Error("moving the secret to another line changed its ID")
	}
	if a.ID == other.ID {
		t.Error("two different secrets got the same ID")
	}
}

// The same secret twice in one file is one finding that shows both lines,
// so fixing one occurrence does not hide the other.
func TestSameSecretTwiceInAFileKeepsBothLines(t *testing.T) {
	var s Set
	for _, line := range []int{40, 3} {
		if err := s.Add(newTestSecret(t, line, fakeSecrets[0])); err != nil {
			t.Fatal(err)
		}
	}
	l := s.List()
	if len(l) != 1 {
		t.Fatalf("got %d findings, want 1", len(l))
	}
	want := []Location{{File: "config/app.env", Line: 3}, {File: "config/app.env", Line: 40}}
	if fmt.Sprint(l[0].Locations) != fmt.Sprint(want) {
		t.Errorf("locations = %v, want %v", l[0].Locations, want)
	}
}

func TestNewSecretLeavesTheCallersBufferAlone(t *testing.T) {
	buf := []byte(fakeSecrets[0])
	if _, err := NewSecret(testKey, "r", "f.env", 1, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != fakeSecrets[0] {
		t.Error("NewSecret changed the caller's buffer")
	}
}

func TestNewSecretRefusesAPathOutsideTheRoot(t *testing.T) {
	for _, p := range []string{"/etc/app.env", "../app.env", `C:\app.env`} {
		if _, err := NewSecret(testKey, "r", p, 1, []byte(fakeSecrets[0])); err == nil {
			t.Errorf("NewSecret took %q", p)
		}
	}
}
