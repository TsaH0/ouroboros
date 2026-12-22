// Package report writes findings for people (HTML, Markdown) and programs
// (SARIF, JSON). Reports leave the machine, so credentials are always removed
// and everything a server chose is escaped.
package report

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
)

const projectURL = "https://github.com/TsaH0/ouroboros"

// Format is a report file format.
type Format string

const (
	HTML     Format = "html"
	Markdown Format = "markdown"
	SARIF    Format = "sarif"
	JSON     Format = "json"
)

// Formats lists the names ParseFormat accepts.
const Formats = "html, markdown, sarif, json"

// ParseFormat returns the format called name.
func ParseFormat(name string) (Format, error) {
	switch f := Format(strings.ToLower(name)); f {
	case HTML, Markdown, SARIF, JSON:
		return f, nil
	case "md":
		return Markdown, nil
	}
	return "", fmt.Errorf("unknown report format %q (want one of %s)", name, Formats)
}

// FormatOf returns the format that path's extension stands for.
func FormatOf(path string) (Format, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".html", ".htm":
		return HTML, nil
	case ".md", ".markdown":
		return Markdown, nil
	case ".sarif":
		return SARIF, nil
	case ".json":
		return JSON, nil
	}
	return "", fmt.Errorf("cannot tell the report format of %q: end it in .html, .md, .sarif or .json", path)
}

// Finding is a finding made safe to share.
type Finding struct {
	model.Finding
	// Fingerprint identifies the issue across runs.
	Fingerprint string `json:"fingerprint"`
}

// Count is the number of findings of one severity.
type Count struct {
	Severity model.Severity `json:"severity"`
	Count    int            `json:"count"`
}

// Report is a set of findings, most severe first.
type Report struct {
	Tool           string    `json:"tool"`
	Version        string    `json:"version,omitempty"`
	Generated      time.Time `json:"generated_at"`
	FalsePositives int       `json:"false_positives_left_out"`
	Summary        []Count   `json:"summary"`
	Findings       []Finding `json:"findings"`
}

var severities = []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo}

// New prepares findings for a report. False positives are only counted.
func New(findings []*model.Finding, now time.Time) *Report {
	r := &Report{Tool: "Ouroboros", Version: version(), Generated: now.UTC().Truncate(time.Second), Findings: []Finding{}}
	counts := map[model.Severity]int{}
	for _, f := range findings {
		if f.Status == model.FindingFalsePositive {
			r.FalsePositives++
			continue
		}
		c := Finding{Finding: *f}
		sum := sha256.Sum256([]byte(f.DedupKey()))
		c.Fingerprint = hex.EncodeToString(sum[:16])
		c.CheckID, c.Title, c.Host = Line(f.CheckID), Line(f.Title), Line(f.Host)
		c.URL = clean(RedactURL(f.URL))
		c.Evidence = strings.TrimSpace(clean(Redact(f.Evidence)))
		c.Detail, c.Remediation = Line(f.Detail), Line(f.Remediation)
		c.Notes = strings.TrimSpace(clean(Redact(f.Notes)))
		if !slices.Contains(severities, c.Severity) {
			c.Severity = model.SeverityInfo // an extension's own word
		}
		if c.Title == "" {
			c.Title = c.CheckID
		}
		if c.FlowIDs == nil {
			c.FlowIDs = []string{}
		}
		counts[c.Severity]++
		r.Findings = append(r.Findings, c)
	}
	slices.SortStableFunc(r.Findings, func(a, b Finding) int { return b.Severity.Rank() - a.Severity.Rank() })
	for _, s := range severities {
		r.Summary = append(r.Summary, Count{s, counts[s]})
	}
	return r
}

func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return ""
}

// Write writes the report to w.
func (r *Report) Write(w io.Writer, format Format) error {
	switch format {
	case HTML:
		return htmlTemplate.Execute(w, r)
	case Markdown:
		_, err := io.WriteString(w, r.markdown())
		return err
	case SARIF:
		return writeJSON(w, r.sarif())
	case JSON:
		return writeJSON(w, r)
	}
	return fmt.Errorf("unknown report format %q", format)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// WriteFile writes the report to path, readable by the current user only.
// Unless overwrite is set, an existing file is an error.
func (r *Report) WriteFile(path string, format Format, overwrite bool) error {
	var b bytes.Buffer
	if err := r.Write(&b, format); err != nil {
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b.Bytes())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

//go:embed report.html
var htmlSource string

var htmlTemplate = template.Must(template.New("report").Parse(htmlSource))

// ------------------------------------------------------------- Markdown --

// markdownSpecial also breaks @mentions and #references, which GitHub would
// otherwise act on when a report is pasted into an issue.
var markdownSpecial = strings.NewReplacer(`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`,
	"<", "&lt;", ">", "&gt;", "&", "&amp;", "|", `\|`, "!", `\!`, "~", `\~`, "@", "@\u200b", "#", "#\u200b", "://", ":\u200b//")

// code returns s as a code span or block that s cannot end.
func code(s string) string {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	if strings.Contains(s, "\n") {
		fence := strings.Repeat("`", max(3, longest+1))
		return "\n\n" + fence + "text\n" + s + "\n" + fence
	}
	fence := strings.Repeat("`", longest+1)
	return fence + " " + s + " " + fence
}

func (r *Report) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Security report\n\nGenerated by Ouroboros on %s. Credentials were removed.\n\n", r.Generated.Format("2006-01-02 15:04 UTC"))
	b.WriteString("| Severity | Findings |\n|---|---|\n")
	for _, c := range r.Summary {
		fmt.Fprintf(&b, "| %s | %d |\n", c.Severity, c.Count)
	}
	if r.FalsePositives > 0 {
		fmt.Fprintf(&b, "\nLeft out as false positives: %d.\n", r.FalsePositives)
	}
	if len(r.Findings) == 0 {
		b.WriteString("\nNo findings.\n")
	}
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "\n## %d. [%s] %s\n\n", i+1, f.Severity, markdownSpecial.Replace(f.Title))
		fmt.Fprintf(&b, "- **URL:** %s\n- **Check:** %s\n- **Confidence:** %s\n- **Status:** %s\n",
			code(f.URL), code(f.CheckID), markdownSpecial.Replace(string(f.Confidence)), f.Status)
		if f.Detail != "" {
			b.WriteString("\n" + markdownSpecial.Replace(f.Detail) + "\n")
		}
		if f.Evidence != "" {
			b.WriteString("\n**Evidence:** " + code(f.Evidence) + "\n")
		}
		if f.Remediation != "" {
			b.WriteString("\n**Fix:** " + markdownSpecial.Replace(f.Remediation) + "\n")
		}
		if f.Notes != "" {
			b.WriteString("\n**Notes:** " + code(f.Notes) + "\n")
		}
	}
	return b.String()
}
