package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/textarea"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/TsaH0/ouroboros/internal/model"
)

// flowSource is implemented by views with a selected flow (History, Logger,
// Target, Issues, Intercept). Send-To, Inspector and $EDITOR act on it.
type flowSource interface {
	SelectedFlow() *model.Flow
}

// keyOwner lets a view claim a letter that is also a global shortcut (i, N,
// P, T, I, z), e.g. Decoder's "i" must edit, not import scope. Digits and
// "?" stay global so workspace switching always works.
type keyOwner interface {
	OwnsKey(k string) bool
}

// toastMsg shows a transient message in the top bar.
type toastMsg string

func toast(format string, args ...any) tea.Cmd {
	s := fmt.Sprintf(format, args...)
	return func() tea.Msg { return toastMsg(s) }
}

// toolTickMsg refreshes views that mirror engine state (sitemap, logger,
// issues). One tick per second while the engine is attached.
type toolTickMsg struct{}

func toolTick() tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return toolTickMsg{} })
}

var (
	stTitle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent))
	stMuted   = lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted))
	stSel     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color("238"))
	stErr     = lipgloss.NewStyle().Foreground(lipgloss.Color(colRed))
	stOK      = lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen))
	stWarn    = lipgloss.NewStyle().Foreground(lipgloss.Color(colYellow))
	stAdd     = lipgloss.NewStyle().Foreground(lipgloss.Color("255")).Background(lipgloss.Color("22"))
	stDel     = lipgloss.NewStyle().Foreground(lipgloss.Color("255")).Background(lipgloss.Color("52"))
	stTab     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color(colAccent))
	stInsert  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205"))
	stTabIdle = lipgloss.NewStyle().Foreground(lipgloss.Color("248"))
	stStrong  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	stBar     = lipgloss.NewStyle().Background(lipgloss.Color("236"))
	stHeader  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("250"))
)

// listWindow returns the [start, end) slice of n rows that keeps cursor
// visible in height rows.
func listWindow(n, cursor, height int) (int, int) {
	if height < 1 {
		height = 1
	}
	start := 0
	if cursor >= height {
		start = cursor - height + 1
	}
	end := min(n, start+height)
	return start, end
}

// renderRows renders rows with the cursor row highlighted, clipped to width.
func renderRows(rows []string, cursor, height, width int) string {
	start, end := listWindow(len(rows), cursor, height)
	var b strings.Builder
	for i := start; i < end; i++ {
		line := truncate(rows[i], max(10, width))
		if i == cursor {
			line = stSel.Render(padRight(line, width))
		}
		b.WriteString(line)
		if i < end-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// truncate shortens s to w terminal cells, ending in "…". It counts wide
// characters correctly and keeps ANSI styling intact.
func truncate(s string, w int) string {
	if w <= 0 {
		return s
	}
	return ansi.Truncate(s, w, "…")
}

func padRight(s string, w int) string {
	if pad := w - lipgloss.Width(s); pad > 0 {
		return s + strings.Repeat(" ", pad)
	}
	return s
}

func clamp(v, lo, hi int) int { return max(lo, min(v, hi)) }

func clampCursor(c, n int) int {
	if n == 0 {
		return 0
	}
	return clamp(c, 0, n-1)
}

// moveCursor handles j/k/g/G/pgup/pgdown for list views; ok is false when k
// is not a movement key.
func moveCursor(k string, cursor, n, page int) (int, bool) {
	switch k {
	case "j", "down":
		return clampCursor(cursor+1, n), true
	case "k", "up":
		return clampCursor(cursor-1, n), true
	case "g", "home":
		return 0, true
	case "G", "end":
		return clampCursor(n-1, n), true
	case "pgdown", "ctrl+d":
		return clampCursor(cursor+max(1, page), n), true
	case "pgup", "ctrl+u":
		return clampCursor(cursor-max(1, page), n), true
	}
	return cursor, false
}

// sideBySide joins two blocks, giving the left one leftW columns.
func sideBySide(left, right string, leftW, totalW, height int) string {
	l := lipgloss.NewStyle().Width(leftW).MaxWidth(leftW).Height(height).MaxHeight(height).Render(left)
	r := lipgloss.NewStyle().Width(max(1, totalW-leftW-1)).MaxWidth(max(1, totalW-leftW-1)).Height(height).MaxHeight(height).
		Border(lipgloss.NormalBorder(), false, false, false, true).BorderForeground(lipgloss.Color("238")).Render(right)
	return lipgloss.JoinHorizontal(lipgloss.Top, l, r)
}

// newTextarea returns a multi-line input. The widget's default refuses new
// lines after 99 of them.
func newTextarea(placeholder string) textarea.Model {
	in := textarea.New()
	in.Placeholder = placeholder
	in.MaxHeight = 9999
	return in
}

func bg() context.Context { return context.Background() }
