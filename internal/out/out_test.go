package out

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode"
)

func TestExitCodesAreTheContract(t *testing.T) {
	// The numbers are public: agents branch on them. Same as komando where
	// cops uses them; 9 is cops's own.
	want := map[string]int{
		"ok": 0, "error": 1, "usage": 2, "not found": 3,
		"policy": 6, "timeout": 7, "conflict": 8, "gate failed": 9,
	}
	got := map[string]int{
		"ok": ExitOK, "error": ExitError, "usage": ExitUsage, "not found": ExitNotFound,
		"policy": ExitPolicy, "timeout": ExitTimeout, "conflict": ExitConflict, "gate failed": ExitGateFailed,
	}
	for name, n := range want {
		if got[name] != n {
			t.Errorf("%s = %d, want %d", name, got[name], n)
		}
	}
}

func TestWriteSuccessEnvelope(t *testing.T) {
	var b bytes.Buffer
	env := Envelope{OK: true, Command: "version", Data: map[string]string{"version": "1.2.3"}, Meta: Meta{Version: "1.2.3", DurationMS: 5}}
	if err := Write(&b, env, false); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatalf("not one JSON object: %v: %q", err, b.String())
	}
	if m["ok"] != true || m["command"] != "version" {
		t.Fatalf("envelope = %v", m)
	}
	if _, has := m["error"]; has {
		t.Fatal("success envelope has an error field")
	}
	meta := m["meta"].(map[string]any)
	if meta["contract"] != float64(Contract) || meta["version"] != "1.2.3" {
		t.Fatalf("meta = %v", meta)
	}
	if !strings.HasSuffix(b.String(), "\n") || strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("want one line ending in a newline, got %q", b.String())
	}
}

func TestWriteErrorEnvelopeAlwaysHasAHint(t *testing.T) {
	var b bytes.Buffer
	e := Errf(ExitNotFound, "TARGET_NOT_FOUND", "", "no target %q", "x")
	if err := Write(&b, Envelope{Command: "check", Error: e}, false); err != nil {
		t.Fatal(err)
	}
	var m struct {
		OK    bool `json:"ok"`
		Error struct {
			Code, Message, Hint string
		} `json:"error"`
	}
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.OK || m.Error.Code != "TARGET_NOT_FOUND" || m.Error.Message != `no target "x"` || m.Error.Hint == "" {
		t.Fatalf("error = %+v", m)
	}
}

func TestEveryExitCodeHasADefaultHint(t *testing.T) {
	for _, n := range []int{ExitError, ExitUsage, ExitNotFound, ExitPolicy, ExitTimeout, ExitConflict, ExitGateFailed} {
		if DefaultHint(n) == "" {
			t.Errorf("exit %d has no default hint", n)
		}
	}
}

func TestUsageError(t *testing.T) {
	e := Usage("bad flag %s", "--x")
	if e.Exit != ExitUsage || e.Code != "USAGE" || e.Message != "bad flag --x" {
		t.Fatalf("usage error = %+v", e)
	}
	if e.Error() != "USAGE: bad flag --x" {
		t.Fatalf("Error() = %q", e.Error())
	}
}

func TestWriteDoesNotEscapeHTML(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, Envelope{OK: true, Command: "x", Data: "a<b&c"}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "a<b&c") {
		t.Fatalf("html was escaped: %q", b.String())
	}
}

func TestPrettyWritesIndentedJSON(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, Envelope{OK: true, Command: "x"}, true); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.String(), "\n") < 3 {
		t.Fatalf("not indented: %q", b.String())
	}
}

func TestErrorMessageIsNotHTMLEscaped(t *testing.T) {
	var b bytes.Buffer
	e := Errf(ExitError, "X", "", "a<b")
	if err := Write(&b, Envelope{Command: "x", Error: e}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "a<b") {
		t.Fatalf("html was escaped: %q", b.String())
	}
}

// What does not print is escaped, and reads back as it was.
func TestWriteEscapesWhatDoesNotPrint(t *testing.T) {
	const name = "a\u009b2J\u202eb\x7f\U000e0001\u2028é日"
	var b bytes.Buffer
	if err := Write(&b, Envelope{OK: true, Data: name}, false); err != nil {
		t.Fatal(err)
	}
	for _, r := range strings.TrimSuffix(b.String(), "\n") {
		if !unicode.IsPrint(r) {
			t.Errorf("the envelope holds %U", r)
		}
	}
	var e struct{ Data string }
	if err := json.Unmarshal(b.Bytes(), &e); err != nil || e.Data != name {
		t.Errorf("read back %q (%v), want %q", e.Data, err, name)
	}
}

// meta holds only fields that cops sets on every answer. A field that
// nothing sets would be a promise of v1.0.0 with nothing behind it.
func TestMetaHasOnlyFieldsThatAreSet(t *testing.T) {
	var names []string
	m := reflect.TypeFor[Meta]()
	for i := range m.NumField() {
		names = append(names, strings.Split(m.Field(i).Tag.Get("json"), ",")[0])
	}
	if want := []string{"contract", "version", "duration_ms"}; !slices.Equal(names, want) {
		t.Errorf("meta fields = %q, want %q", names, want)
	}
}
