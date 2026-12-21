package finding

import (
	"encoding/json"
	"math"
	"testing"
)

func TestSeverityOrder(t *testing.T) {
	order := []Severity{SeverityUnrated, SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
	for i := 1; i < len(order); i++ {
		if !(order[i] > order[i-1]) {
			t.Errorf("%v is not above %v", order[i], order[i-1])
		}
	}
}

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		in   string
		want Severity
	}{
		{"critical", SeverityCritical},
		{"CRITICAL", SeverityCritical},
		{" High ", SeverityHigh},
		{"ERROR", SeverityHigh},     // semgrep and SARIF level
		{"WARNING", SeverityMedium}, // semgrep and SARIF level
		{"warning", SeverityMedium},
		{"moderate", SeverityMedium}, // GitHub and npm advisories
		{"medium", SeverityMedium},
		{"low", SeverityLow},
		{"note", SeverityLow}, // SARIF level
		{"INFO", SeverityInfo},
		{"informational", SeverityInfo},
		{"none", SeverityInfo},
		{"unknown", SeverityUnrated}, // not rated is not medium, nor low risk
		{"Unrated", SeverityUnrated},
		{"9.8", SeverityCritical},
		{"9.0", SeverityCritical},
		{"8.9", SeverityHigh},
		{"7.0", SeverityHigh},
		{"6.9", SeverityMedium},
		{"4.0", SeverityMedium},
		{"3.9", SeverityLow},
		{"0.1", SeverityLow},
		{"0", SeverityInfo},
		{"10", SeverityCritical},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseSeverity(tt.in)
			if err != nil {
				t.Fatalf("ParseSeverity(%q) error: %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("ParseSeverity(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseSeverityRejects(t *testing.T) {
	for _, in := range []string{"", "severe", "10.1", "-1", "NaN", "Inf", "1e3"} {
		if got, err := ParseSeverity(in); err == nil {
			t.Errorf("ParseSeverity(%q) = %v, want an error", in, got)
		}
	}
	if _, err := SeverityFromCVSS(math.NaN()); err == nil {
		t.Error("SeverityFromCVSS(NaN) gave no error")
	}
}

func TestSeverityJSONIsTheSixWords(t *testing.T) {
	for s, word := range map[Severity]string{
		SeverityCritical: "critical", SeverityHigh: "high", SeverityMedium: "medium",
		SeverityLow: "low", SeverityInfo: "info", SeverityUnrated: "unrated",
	} {
		b, err := json.Marshal(s)
		if err != nil || string(b) != `"`+word+`"` {
			t.Errorf("Marshal(%d) = %s, %v; want %q", s, b, err, word)
		}
		var back Severity
		if err := json.Unmarshal(b, &back); err != nil || back != s {
			t.Errorf("Unmarshal(%s) = %v, %v", b, back, err)
		}
	}
	var unset Severity
	if _, err := json.Marshal(unset); err == nil {
		t.Error("an unset severity marshalled; want an error")
	}
	var s Severity
	if err := json.Unmarshal([]byte(`"moderate"`), &s); err == nil {
		t.Error("stored JSON took a foreign word; only the six words are stored")
	}
}

func TestConfidenceJSON(t *testing.T) {
	for c, word := range map[Confidence]string{ConfidenceHigh: "high", ConfidenceMedium: "medium", ConfidenceLow: "low"} {
		b, err := json.Marshal(c)
		if err != nil || string(b) != `"`+word+`"` {
			t.Errorf("Marshal(%d) = %s, %v; want %q", c, b, err, word)
		}
	}
	if !(ConfidenceHigh > ConfidenceMedium && ConfidenceMedium > ConfidenceLow) {
		t.Error("confidence order is wrong")
	}
	var unset Confidence
	if _, err := json.Marshal(unset); err == nil {
		t.Error("an unset confidence marshalled; want an error")
	}
}
