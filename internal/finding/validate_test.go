package finding

import (
	"encoding/json"
	"strings"
	"testing"
)

// Every place with a file is relative to the scan root, as in an ID; an
// absolute path would put the person's home folder into a report.
func TestValidateChecksEveryFile(t *testing.T) {
	for _, file := range []string{"/home/u/repo/go.sum", "../go.sum", `C:\repo\go.sum`, `sub\go.sum`, "./go.sum"} {
		f := sample(t, "x")
		f.Locations = append(f.Locations, Location{File: file})
		if f.Validate() == nil {
			t.Errorf("Validate took the file %q", file)
		}
	}
	f := sample(t, "x")
	f.Locations = append(f.Locations, Location{URL: "https://example.test/login"})
	if err := f.Validate(); err != nil {
		t.Errorf("a place without a file was refused: %v", err)
	}
}

// Error text is fixed: it never repeats the input, which may be a secret
// copied into the wrong field.
func TestErrorsDoNotRepeatTheInput(t *testing.T) {
	value := fakeSecrets[0]
	q := `"` + value + `"`
	var (
		k  Kind
		s  Severity
		c  Confidence
		r  Reachable
		st Status
	)
	_, e1 := ParseKind(value)
	_, e2 := ParseSeverity(value)
	_, e3 := Reachable(value).MarshalText()
	_, e4 := Status(value).MarshalText()
	_, e5 := Transition(Status(value), true)
	_, e6 := CodeID("r", "/"+value, "x")
	_, e7 := CodeID("r", "../"+value, "x")
	errs := []error{
		e1, e2, e3, e4, e5, e6, e7,
		json.Unmarshal([]byte(q), &k),
		json.Unmarshal([]byte(q), &s),
		json.Unmarshal([]byte(q), &c),
		json.Unmarshal([]byte(q), &r),
		json.Unmarshal([]byte(q), &st),
	}
	for i, err := range errs {
		if err == nil {
			t.Errorf("case %d gave no error", i)
			continue
		}
		if strings.Contains(err.Error(), value[:6]) {
			t.Errorf("case %d error repeats the input: %v", i, err)
		}
	}
}
