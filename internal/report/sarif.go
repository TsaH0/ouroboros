package report

import (
	"net/url"
	"path"
	"strings"

	"github.com/TsaH0/ouroboros/internal/model"
)

// The part of SARIF 2.1.0 that GitHub code scanning reads.
type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool struct {
			Driver sarifDriver `json:"driver"`
		} `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version,omitempty"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	sarifText struct {
		Text string `json:"text"`
	}
	sarifRule struct {
		ID               string    `json:"id"`
		Name             string    `json:"name"`
		ShortDescription sarifText `json:"shortDescription"`
		FullDescription  sarifText `json:"fullDescription"`
		Help             sarifText `json:"help"`
		Default          struct {
			Level string `json:"level"`
		} `json:"defaultConfiguration"`
		Properties map[string]any `json:"properties"`
	}
	sarifResult struct {
		RuleID       string            `json:"ruleId"`
		RuleIndex    int               `json:"ruleIndex"`
		Level        string            `json:"level"`
		Message      sarifText         `json:"message"`
		Locations    []sarifLocation   `json:"locations"`
		Fingerprints map[string]string `json:"partialFingerprints"`
		Properties   map[string]any    `json:"properties"`
	}
	sarifLocation struct {
		Physical struct {
			Artifact struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine   int `json:"startLine"`
				StartColumn int `json:"startColumn"`
				EndLine     int `json:"endLine"`
				EndColumn   int `json:"endColumn"`
			} `json:"region"`
		} `json:"physicalLocation"`
	}
)

// sarifSeverity gives the SARIF level and GitHub's security-severity score.
var sarifSeverity = map[model.Severity]struct{ level, score string }{
	model.SeverityCritical: {"error", "9.5"},
	model.SeverityHigh:     {"error", "8.0"},
	model.SeverityMedium:   {"warning", "5.5"},
	model.SeverityLow:      {"note", "2.5"},
	model.SeverityInfo:     {"note", ""}, // none
}

func (r *Report) sarif() sarifLog {
	run := sarifRun{Results: []sarifResult{}}
	run.Tool.Driver = sarifDriver{Name: r.Tool, Version: r.Version, InformationURI: projectURL, Rules: []sarifRule{}}
	index := map[string]int{}
	for _, f := range r.Findings {
		// GitHub takes the severity from the rule, so a check that reports
		// several needs a rule for each. What follows ":" names an instance,
		// such as one cookie.
		check, _, _ := strings.Cut(f.CheckID, ":")
		if check == "" {
			check = "other"
		}
		id := limit(check, 200) + "/" + string(f.Severity)
		i, ok := index[id]
		if !ok {
			i = len(run.Tool.Driver.Rules)
			index[id] = i
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, newRule(id, check, f))
		}
		text := f.Title + ". " + f.URL
		if f.Evidence != "" {
			text += "\n" + f.Evidence
		}
		// Brackets would be read as links to related locations.
		text = strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`).Replace(limit(text, 900))
		res := sarifResult{RuleID: id, RuleIndex: i, Level: sarifSeverity[f.Severity].level, Message: sarifText{text},
			Fingerprints: map[string]string{"primaryLocationLineHash": f.Fingerprint + ":1"},
			Properties:   map[string]any{"url": f.URL, "confidence": f.Confidence, "status": f.Status},
			Locations:    make([]sarifLocation, 1)}
		loc := &res.Locations[0].Physical
		loc.Artifact.URI = location(f)
		loc.Region.StartLine, loc.Region.StartColumn, loc.Region.EndLine, loc.Region.EndColumn = 1, 1, 1, 2
		run.Results = append(run.Results, res)
	}
	return sarifLog{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{run}}
}

func newRule(id, check string, f Finding) sarifRule {
	or := func(s, other string) sarifText {
		if s == "" {
			s = other
		}
		return sarifText{limit(s, 1000)}
	}
	name := strings.ReplaceAll(check, "-", " ")
	sev := sarifSeverity[f.Severity]
	rule := sarifRule{ID: id, Name: limit(check, 200), ShortDescription: or(name, id), FullDescription: or(f.Detail, name), Help: or(f.Remediation, name),
		Properties: map[string]any{"tags": []string{"security"}}}
	rule.Default.Level = sev.level
	if sev.score != "" {
		rule.Properties["security-severity"] = sev.score
	}
	return rule
}

// location returns "host/path". Code scanning expects files of the repository
// and rejects absolute URIs with another scheme than the checkout's.
func location(f Finding) string {
	host, p := f.Host, "/"
	if u, err := url.Parse(f.URL); err == nil && u.Host != "" {
		host, p = u.Host, u.EscapedPath()
	}
	// A colon in the first segment would make it a scheme.
	host = strings.NewReplacer(":", "_", "/", "_", "[", "", "]", "").Replace(host)
	if strings.Trim(host, ".") == "" {
		host = "unknown-host"
	}
	return url.PathEscape(host) + strings.TrimSuffix(path.Clean("/"+p), "/")
}

// limit shortens s to n characters.
func limit(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
