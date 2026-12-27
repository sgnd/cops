package report

import (
	"bytes"
	"encoding/json"

	"github.com/sgnd/cops/internal/finding"
)

// SARIF 2.1.0. The structs hold only the fields a code-scanning view reads,
// in the order the schema lays them out. A field that does not apply is left
// out with omitempty, so the file stays small and valid.

const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifInfoURI = "https://cops.efolusi.com"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     sarifText      `json:"shortDescription"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// renderSARIF writes the findings as one SARIF run. Each distinct finding
// rule becomes one reportingDescriptor in driver.rules, in first-encounter
// order; each finding becomes one result pointing at its rule by index. The
// finding id is a partialFingerprint, so a code-scanning view tracks the same
// finding across runs even when its line moves.
func renderSARIF(in Input) ([]byte, error) {
	driver := sarifDriver{
		Name:           orCops(in.Tool),
		Version:        in.Version,
		InformationURI: sarifInfoURI,
		Rules:          []sarifRule{},
	}
	index := map[string]int{} // rule id -> its place in driver.Rules
	results := make([]sarifResult, 0, len(in.Findings))
	for _, f := range in.Findings {
		id := clean(f.Rule)
		i, ok := index[id]
		if !ok {
			i = len(driver.Rules)
			index[id] = i
			driver.Rules = append(driver.Rules, ruleOf(f, id))
		}
		results = append(results, resultOf(f, id, i))
	}
	log := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(log); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func ruleOf(f finding.Finding, id string) sarifRule {
	props := map[string]any{"kind": string(f.Kind)}
	if sev := securitySeverity(f.Severity); sev != "" {
		props["security-severity"] = sev
	}
	tags := []string{"security", string(f.Kind)}
	if f.CWE != "" {
		tags = append(tags, f.CWE)
		props["cwe"] = f.CWE
	}
	if f.OWASP != "" {
		tags = append(tags, f.OWASP)
		props["owasp"] = f.OWASP
	}
	props["tags"] = tags
	return sarifRule{
		ID:                   id,
		Name:                 id,
		ShortDescription:     sarifText{Text: cleanTitle(f)},
		DefaultConfiguration: sarifConfig{Level: sarifLevel(f.Severity)},
		Properties:           props,
	}
}

func resultOf(f finding.Finding, id string, idx int) sarifResult {
	props := map[string]any{
		"severity":   f.Severity.String(),
		"confidence": f.Confidence.String(),
		"status":     string(f.Status),
		"kind":       string(f.Kind),
	}
	if f.CVE != "" {
		props["cve"] = f.CVE
	}
	if f.CWE != "" {
		props["cwe"] = f.CWE
	}
	if f.OWASP != "" {
		props["owasp"] = f.OWASP
	}
	if f.Reachable != "" {
		props["reachable"] = string(f.Reachable)
	}
	if f.EPSS > 0 {
		props["epss"] = f.EPSS
	}
	if f.KEV {
		props["kev"] = true
	}
	if f.Fix != "" {
		props["fix"] = clean(f.Fix)
	}
	return sarifResult{
		RuleID:              id,
		RuleIndex:           idx,
		Level:               sarifLevel(f.Severity),
		Message:             sarifText{Text: cleanTitle(f)},
		Locations:           locationsOf(f),
		PartialFingerprints: map[string]string{"copsFindingId": clean(f.ID)},
		Properties:          props,
	}
}

// locationsOf renders the file locations of a finding as SARIF physical
// locations. A finding whose places are only a package or a URL has no
// physical location; the package sits in the result properties instead and
// the result is still valid without a location.
func locationsOf(f finding.Finding) []sarifLocation {
	var ls []sarifLocation
	for _, l := range f.Locations {
		if l.File == "" {
			continue
		}
		phys := sarifPhysical{ArtifactLocation: sarifArtifact{URI: clean(l.File)}}
		if l.Line > 0 {
			phys.Region = &sarifRegion{StartLine: l.Line}
		}
		ls = append(ls, sarifLocation{PhysicalLocation: phys})
	}
	return ls
}

func cleanTitle(f finding.Finding) string {
	if t := clean(f.Title); t != "" {
		return t
	}
	return clean(f.Rule)
}

func orCops(name string) string {
	if name == "" {
		return "cops"
	}
	return clean(name)
}
