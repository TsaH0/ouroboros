package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/model"
)

func (m *HistoryModel) View() string {
	if m.pickingPreset {
		return m.renderHeaderBar() + "\n" + m.renderPresetPicker()
	}
	parts := []string{m.renderHeaderBar()}
	if m.searching {
		searchBar := lipgloss.NewStyle().
			Foreground(lipgloss.Color("255")).
			Background(lipgloss.Color("236")).
			Width(max(20, m.width-2)).
			Render(m.searchInput.View())
		parts = append(parts, searchBar)
	} else if m.searchQuery != "" {
		pill := lipgloss.NewStyle().
			Foreground(lipgloss.Color(colYellow)).
			Render(fmt.Sprintf(" / %s  (%s — esc to clear)", m.searchQuery, m.matchCount()))
		parts = append(parts, pill)
	}
	if m.loadErr != nil {
		parts = append(parts, stErr.Render(" ✗ "+m.loadErr.Error()))
	}
	parts = append(parts, m.table.View())
	if pH := m.previewHeight(); pH > 0 {
		parts = append(parts, m.renderLivePreview(pH))
	}
	return strings.Join(parts, "\n")
}

func (m *HistoryModel) matchCount() string {
	if m.filter.HasText() && !m.textReady && m.loadErr == nil && !m.searching {
		return "searching…"
	}
	return fmt.Sprintf("%d/%d matches", len(m.rows), len(m.allFlows))
}

func (m *HistoryModel) renderHeaderBar() string {
	total := len(m.allFlows)
	shown := len(m.rows)

	logoPart := stTitle.Render("◉ Ouroboros") + stMuted.Render(" │ ")
	presetPart := lipgloss.NewStyle().
		Foreground(lipgloss.Color(colAccent)).Bold(true).
		Render("⊙ " + m.activePreset)
	presetPart = logoPart + presetPart

	var filterPart string
	if m.scopeFilter {
		filterPart = lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen)).
			Render(fmt.Sprintf(" [in-scope: %d/%d]", shown, total))
	} else if m.searchQuery != "" {
		filterPart = lipgloss.NewStyle().Foreground(lipgloss.Color(colYellow)).
			Render(fmt.Sprintf(" [filtered: %d/%d]", shown, total))
	} else {
		filterPart = lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).
			Render(fmt.Sprintf(" [%d flows]", total))
	}

	previewTag := ""
	if m.showPreview {
		previewTag = lipgloss.NewStyle().Foreground(lipgloss.Color(colAccent)).Render(" [split]")
	}

	helpPart := lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).
		Render("  /:search f:scope v:split y:cURL r:repeat ?:help")

	return presetPart + filterPart + previewTag + helpPart
}

// renderLivePreview shows the selected flow under the table, reusing the last
// rendering while nothing relevant has changed.
func (m *HistoryModel) renderLivePreview(height int) string {
	flow := m.SelectedFlow()
	c := &m.preview
	if flow == nil || c.flow != flow || c.tab != m.previewTab || c.width != m.width || c.height != height {
		*c = previewCache{flow: flow, tab: m.previewTab, width: m.width, height: height, out: m.renderPreview(flow, height)}
	}
	return c.out
}

func (m *HistoryModel) renderPreview(flow *model.Flow, height int) string {
	w := max(36, m.width-2)
	borderStyle := lipgloss.NewStyle().
		BorderTop(true).
		BorderStyle(lipgloss.NormalBorder()).
		BorderForeground(lipgloss.Color(colMuted)).
		Width(w)

	if flow == nil {
		return borderStyle.Render(lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).
			Render(" Inspector — point your browser at the proxy address in the top bar to capture traffic"))
	}

	maxLines := max(3, height-2)
	clipLines := func(s string, maxL, maxW int) string {
		lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
		if len(lines) > maxL {
			lines = append(lines[:maxL-1], stMuted.Render("… press Enter for full view"))
		}
		for i, l := range lines {
			if lipgloss.Width(l) > maxW && maxW > 4 {
				// Use byte truncation only if plain, or let lipgloss MaxWidth handle ANSI safely.
				lines[i] = lipgloss.NewStyle().MaxWidth(maxW).Render(l)
			}
		}
		return strings.Join(lines, "\n")
	}

	// Wide terminal: Burp/Caido side-by-side Request | Response preview.
	if w >= 96 {
		colW := (w - 3) / 2
		reqTitle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render("Request")
		respTitle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render("Response")
		if flow.Response != nil {
			respTitle += "  " + renderStatusBadge(flow.Response.StatusCode) +
				stMuted.Render(
					fmt.Sprintf("  %dms · %s", flow.Duration.Milliseconds(), formatByteSize(len(flow.Response.Body))))
		}
		left := lipgloss.NewStyle().Width(colW).Render(reqTitle + "\n" + clipLines(renderRequestBlock(flow.Request, previewBody), maxLines, colW))
		right := lipgloss.NewStyle().Width(colW).
			BorderLeft(true).BorderStyle(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(colMuted)).
			PaddingLeft(1).
			Render(respTitle + "\n" + clipLines(renderResponseBlock(flow.Response, previewBody), maxLines, colW-2))
		return borderStyle.Render(lipgloss.JoinHorizontal(lipgloss.Top, left, right))
	}

	// Narrow terminal: tabbed Request / Response preview (Tab to toggle).
	reqLabel := " Request "
	respLabel := " Response "
	var body string
	if m.previewTab == 0 {
		reqLabel = lipgloss.NewStyle().Bold(true).Background(lipgloss.Color(colAccent)).Foreground(lipgloss.Color("255")).Render(reqLabel)
		respLabel = stMuted.Render(respLabel)
		body = clipLines(renderRequestBlock(flow.Request, previewBody), maxLines, w)
	} else {
		reqLabel = stMuted.Render(reqLabel)
		respLabel = lipgloss.NewStyle().Bold(true).Background(lipgloss.Color(colAccent)).Foreground(lipgloss.Color("255")).Render(respLabel)
		body = clipLines(renderResponseBlock(flow.Response, previewBody), maxLines, w)
	}
	hint := stMuted.Render("  (tab: switch  v: hide)")
	return borderStyle.Render(reqLabel + respLabel + hint + "\n" + body)
}

func (m *HistoryModel) renderPresetPicker() string {
	var b strings.Builder
	b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).
		Render("  Switch Scope Preset") + "\n\n")

	active := ""
	if m.scopeMgr != nil {
		active = m.scopeMgr.ActivePresetID()
	}

	drawRow := func(idx int, label string, id string) {
		cursor := "  "
		if m.presetCursor == idx {
			cursor = lipgloss.NewStyle().Foreground(lipgloss.Color(colAccent)).Render("▶ ")
		}
		mark := ""
		if id == active {
			mark = lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen)).Render(" ●")
		}
		b.WriteString(cursor + label + mark + "\n")
	}

	drawRow(0, "Global (all rules)", "")
	for i, p := range m.presetList {
		drawRow(i+1, p.Name, p.ID)
	}

	b.WriteString("\n" + lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).
		Render("  j/k:move  enter:select  esc:cancel"))
	return b.String()
}
