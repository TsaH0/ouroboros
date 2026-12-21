package mcpserver

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The Advisor skill and the MCP resources word the same guidance differently.
// The facts in it (CVSS scores, 404 signatures, the gate) must stay the same.
func TestDocsAgreeWithTheAdvisorSkill(t *testing.T) {
	b, err := os.ReadFile("../skill/assets/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	skill := string(b)
	doc := func(name string) string {
		b, err := docsFS.ReadFile("docs/" + name + ".md")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	gate := doc("validation-gate")
	questions := regexp.MustCompile(`(?m)^\d\. \*\*`).FindAllString(gate, -1)
	skillQuestions := regexp.MustCompile(`(?m)^\*\*Q\d:`).FindAllString(skill, -1)
	if len(questions) != 7 || len(skillQuestions) != 7 {
		t.Errorf("gate has %d questions, skill has %d, want 7 in both", len(questions), len(skillQuestions))
	}

	score := regexp.MustCompile(`\d\.\d (?:Medium|High|Critical)`)
	_, quick, ok := strings.Cut(skill, "**CVSS quick:**")
	if !ok {
		t.Fatal("the skill has no CVSS list")
	}
	quick, _, _ = strings.Cut(quick, "\n")
	got, want := score.FindAllString(gate, -1), score.FindAllString(quick, -1)
	if len(got) == 0 || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("CVSS scores differ:\n docs  %v\n skill %v", got, want)
	}

	// Signatures with a version placeholder (x.y) cannot be compared literally.
	checked := 0
	for _, line := range strings.Split(doc("fingerprinting"), "\n") {
		if !strings.HasPrefix(line, "| ") || strings.Contains(line, "x.y") || strings.Contains(line, "2.4.x") {
			continue
		}
		for _, sig := range regexp.MustCompile("`([^`]{12,})`").FindAllStringSubmatch(line, -1) {
			checked++
			if !strings.Contains(skill, sig[1]) {
				t.Errorf("404 signature %q is not in the skill", sig[1])
			}
		}
	}
	if checked < 8 {
		t.Errorf("only %d signatures compared: has the table format changed?", checked)
	}
}
