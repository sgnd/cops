package finding

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Severity is how bad a finding is. The levels are ordered, so a plain
// comparison works: SeverityCritical > SeverityHigh. The zero value is unset
// and is refused when a finding is written, so a mapper cannot forget it.
type Severity uint8

// The levels, lowest first. Unrated is below info so that any severity
// someone gave beats it when two reports merge; it is no level of risk, and
// a gate reads it apart.
const (
	SeverityUnrated Severity = iota + 1
	SeverityInfo
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityWords = [...]string{"", "unrated", "info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if int(s) < len(severityWords) && s != 0 {
		return severityWords[s]
	}
	return fmt.Sprintf("severity(%d)", uint8(s))
}

// ParseSeverity maps the word or score another tool gives to one of the
// levels. Case and outer spaces are ignored.
//
//	critical                              -> critical
//	high, error (semgrep, SARIF)          -> high
//	medium, moderate, warning, warn       -> medium
//	low, note (SARIF)                     -> low
//	info, informational, none             -> info
//	unknown, unrated                      -> unrated
//	a CVSS score 0.0 to 10.0              -> its band (SeverityFromCVSS)
//
// "unknown" is unrated, not a level of risk: a tool that did not rate a
// problem has not shown it is harmless, nor that it is medium. Any other word
// is an error, so a new word from a tool is seen instead of guessed.
func ParseSeverity(s string) (Severity, error) {
	w := strings.ToLower(strings.TrimSpace(s))
	switch w {
	case "critical":
		return SeverityCritical, nil
	case "high", "error":
		return SeverityHigh, nil
	case "medium", "moderate", "warning", "warn":
		return SeverityMedium, nil
	case "unknown", "unrated":
		return SeverityUnrated, nil
	case "low", "note":
		return SeverityLow, nil
	case "info", "informational", "none":
		return SeverityInfo, nil
	}
	if score, err := strconv.ParseFloat(w, 64); err == nil {
		return SeverityFromCVSS(score)
	}
	return 0, errors.New("severity word is not known")
}

// SeverityFromCVSS maps a CVSS v3 or v4 base score to its band: 0.0 info
// (CVSS "none"), 0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9 high, 9.0-10.0
// critical. A score outside 0 to 10, or not a number, is an error.
func SeverityFromCVSS(score float64) (Severity, error) {
	switch {
	case math.IsNaN(score) || score < 0 || score > 10:
		return 0, errors.New("CVSS score is outside 0 to 10")
	case score >= 9:
		return SeverityCritical, nil
	case score >= 7:
		return SeverityHigh, nil
	case score >= 4:
		return SeverityMedium, nil
	case score > 0:
		return SeverityLow, nil
	}
	return SeverityInfo, nil
}

// MarshalText writes one of the six words; an unset level is an error.
func (s Severity) MarshalText() ([]byte, error) {
	if s < SeverityUnrated || s > SeverityCritical {
		return nil, errors.New("severity is not set")
	}
	return []byte(severityWords[s]), nil
}

// UnmarshalText takes only the six words. Stored findings are already
// mapped; ParseSeverity is for other tools' output.
func (s *Severity) UnmarshalText(b []byte) error {
	for i := SeverityUnrated; i <= SeverityCritical; i++ {
		if severityWords[i] == string(b) {
			*s = i
			return nil
		}
	}
	return errors.New("severity is not critical, high, medium, low, info or unrated")
}

// Confidence is how sure the engines are that a finding is real. Ordered
// like Severity; the zero value is unset and refused when written.
type Confidence uint8

// The three levels, lowest first.
const (
	ConfidenceLow Confidence = iota + 1
	ConfidenceMedium
	ConfidenceHigh
)

var confidenceWords = [...]string{"", "low", "medium", "high"}

func (c Confidence) String() string {
	if int(c) < len(confidenceWords) && c != 0 {
		return confidenceWords[c]
	}
	return fmt.Sprintf("confidence(%d)", uint8(c))
}

// MarshalText writes low, medium or high; an unset level is an error.
func (c Confidence) MarshalText() ([]byte, error) {
	if c < ConfidenceLow || c > ConfidenceHigh {
		return nil, errors.New("confidence is not set")
	}
	return []byte(confidenceWords[c]), nil
}

// UnmarshalText takes only low, medium or high.
func (c *Confidence) UnmarshalText(b []byte) error {
	for i := ConfidenceLow; i <= ConfidenceHigh; i++ {
		if confidenceWords[i] == string(b) {
			*c = i
			return nil
		}
	}
	return errors.New("confidence is not high, medium or low")
}
