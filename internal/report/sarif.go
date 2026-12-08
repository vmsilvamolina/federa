// Package report renders findings and graphs in interchange formats.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"path/filepath"

	"github.com/vmsilvamolina/federa/internal/fed"
)

// Version is reported as the tool version in SARIF and PolicyReport.
var Version = "0.5.0"

const infoURI = "https://github.com/vmsilvamolina/federa"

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
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	Help             sarifText      `json:"help"`
	DefaultConfig    sarifConfig    `json:"defaultConfiguration"`
	Properties       map[string]any `json:"properties"`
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
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
	Region struct {
		StartLine int `json:"startLine"`
	} `json:"region"`
}

func sarifLevel(s fed.Severity) string {
	switch s {
	case fed.SevCritical, fed.SevHigh:
		return "error"
	case fed.SevMedium:
		return "warning"
	}
	return "note"
}

// securitySeverity is the numeric score GitHub code scanning uses to bucket
// results into critical/high/medium/low.
func securitySeverity(s fed.Severity) string {
	switch s {
	case fed.SevCritical:
		return "9.5"
	case fed.SevHigh:
		return "8.0"
	case fed.SevMedium:
		return "5.5"
	}
	return "2.0"
}

// Fingerprint identifies a finding across runs (same check on same target).
func Fingerprint(f fed.Finding) string {
	key := f.ID + "|" + string(f.Cloud) + "|" + f.Principal + "|" + f.Issuer
	if f.Resource != nil {
		key += "|" + f.Resource.Cluster + "/" + f.Resource.Namespace + "/" + f.Resource.Name
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}

// SARIF writes findings as SARIF 2.1.0. source maps a finding to the
// snapshot file it came from ("" = no location).
func SARIF(w io.Writer, findings []fed.Finding, source func(fed.Finding) string) error {
	index := map[string]int{}
	var rules []sarifRule
	for i, r := range fed.Rules {
		index[r.ID] = i
		rules = append(rules, sarifRule{
			ID: r.ID, Name: r.Name,
			ShortDescription: sarifText{r.Short},
			Help:             sarifText{r.Help},
			DefaultConfig:    sarifConfig{Level: sarifLevel(r.Severity)},
			Properties: map[string]any{
				"security-severity": securitySeverity(r.Severity),
				"tags":              []string{"security", "workload-identity", "federation"},
			},
		})
	}

	results := []sarifResult{}
	for _, f := range findings {
		res := sarifResult{
			RuleID: f.ID, RuleIndex: index[f.ID], Level: sarifLevel(f.Severity),
			Message:             sarifText{f.Message},
			PartialFingerprints: map[string]string{"federaFinding/v1": Fingerprint(f)},
			Properties: map[string]any{
				"cloud": f.Cloud, "principal": f.Principal, "issuer": f.Issuer, "severity": f.Severity,
				"security-severity": securitySeverity(f.Severity),
			},
		}
		if src := source(f); src != "" {
			var loc sarifLocation
			loc.PhysicalLocation.ArtifactLocation.URI = filepath.ToSlash(src)
			loc.PhysicalLocation.Region.StartLine = 1
			res.Locations = []sarifLocation{loc}
		}
		results = append(results, res)
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "federa", Version: Version, InformationURI: infoURI, Rules: rules}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
