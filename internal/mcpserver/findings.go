package mcpserver

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/TsaH0/ouroboros/internal/audit"
	"github.com/TsaH0/ouroboros/internal/model"
)

// ScanFinding is one passive-scanner or extension finding.
type ScanFinding struct {
	ID          string   `json:"id"`
	CheckID     string   `json:"check_id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	Host        string   `json:"host"`
	URL         string   `json:"url"`
	FlowIDs     []string `json:"flow_ids"`
	Evidence    string   `json:"evidence,omitempty"`
	Detail      string   `json:"detail,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Source      string   `json:"source"`
	Status      string   `json:"status"`
	Notes       string   `json:"notes,omitempty"`
	CreatedAt   string   `json:"created_at"`
}

// Findings lists stored findings, most severe and newest first. Findings
// marked false_positive are left out unless includeFalsePositives is set.
func (d *DB) Findings(ctx context.Context, minSeverity, host, status string, includeFalsePositives bool, limit int) ([]ScanFinding, error) {
	db, err := d.conn()
	if err != nil {
		return nil, err
	}
	var w where
	if minSeverity != "" {
		w.add(`severity_rank >= ?`, model.Severity(minSeverity).Rank())
	}
	if host != "" {
		w.add(`host LIKE ? ESCAPE '\'`, likeContains(host))
	}
	if status != "" {
		w.add(`status = ?`, status)
	} else if !includeFalsePositives {
		w.add(`status != ?`, string(model.FindingFalsePositive))
	}
	rows, err := db.QueryContext(ctx, `SELECT id, check_id, title, severity, confidence, host, url, flow_ids,
		evidence, detail, remediation, source, status, notes, created_at
		FROM findings WHERE `+w.sql()+` ORDER BY severity_rank DESC, created_at DESC LIMIT ?`,
		append(w.args, clampLimit(limit))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanFinding{}
	for rows.Next() {
		var f ScanFinding
		var ids string
		if err := rows.Scan(&f.ID, &f.CheckID, &f.Title, &f.Severity, &f.Confidence, &f.Host, &f.URL, &ids,
			&f.Evidence, &f.Detail, &f.Remediation, &f.Source, &f.Status, &f.Notes, &f.CreatedAt); err != nil {
			return nil, err
		}
		if raw, ok := strings.CutPrefix(f.Evidence, "Set-Cookie: "); ok {
			f.Evidence = "Set-Cookie: " + audit.RedactCookie(raw) // older versions stored the value
		}
		_ = json.Unmarshal([]byte(ids), &f.FlowIDs)
		if f.FlowIDs == nil {
			f.FlowIDs = []string{}
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
