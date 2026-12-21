package tui

import (
	"fmt"
	"net/url"
	"strings"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/scope"
)

// reconTab selects which data view to display.
type reconTab int

const (
	reconTabSummary reconTab = iota
	reconTabHosts
	reconTabEndpoints
	reconTabTech
	reconTabVulns
)

var reconTabNames = []string{"Summary", "Hosts", "Endpoints", "Tech", "Vulns"}

// reconKeyMsg keys for ReconModel.
type reconKeyMap struct {
	run     key.Binding
	back    key.Binding
	nextTab key.Binding
	prevTab key.Binding
}

type reconRunMsg struct {
	target string
}

// reconResultMsg carries the recon result back to the TUI.
type reconResultMsg struct {
	summary *recon.ReconSummary
	err     error
	saveErr error // the run finished but could not be stored
}

// ReconModel is the TUI model for the Recon Intelligence Workspace.
type ReconModel struct {
	engine       *recon.Engine
	scopeSvc     scope.Service
	target       textinput.Model
	summary      *recon.ReconSummary
	progress     *recon.ProgressUpdate
	loading      bool
	tab          reconTab
	spinner      spinner.Model
	viewport     viewport.Model
	keymap       reconKeyMap
	width        int
	height       int
	err          error
	scopeBlocked bool
}

// NewReconModel creates a new ReconModel.
func NewReconModel(engine *recon.Engine, sc scope.Service, width, height int) ReconModel {
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = lipgloss.NewStyle().Foreground(lipgloss.Color("205"))

	ti := textinput.New()
	ti.Placeholder = "example.com"
	ti.Focus()
	ti.CharLimit = 256

	vp := viewport.New(viewport.WithWidth(max(20, width-2)), viewport.WithHeight(max(3, height-6)))

	return ReconModel{
		engine:   engine,
		scopeSvc: sc,
		target:   ti,
		spinner:  sp,
		viewport: vp,
		width:    width,
		height:   height,
		tab:      reconTabSummary,
		keymap: reconKeyMap{
			run:     key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "run recon")),
			back:    key.NewBinding(key.WithKeys("q", "esc"), key.WithHelp("q", "back")),
			nextTab: key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "next tab")),
			prevTab: key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("S-tab", "prev tab")),
		},
	}
}

func (m ReconModel) Init() tea.Cmd {
	return textinput.Blink
}

func (m ReconModel) Update(mgs tea.Msg) (ReconModel, tea.Cmd) {
	var cmds []tea.Cmd

	switch v := mgs.(type) {
	case tea.WindowSizeMsg:
		m.width = v.Width
		m.height = v.Height
		m.target.SetWidth(max(20, v.Width-4))
		m.viewport.SetWidth(max(20, v.Width-2))
		m.viewport.SetHeight(max(3, v.Height-6))
		return m, nil

	case tea.KeyPressMsg:
		// If loading, only allow quit.
		if m.loading {
			if key.Matches(v, m.keymap.back) {
				return m, func() tea.Msg { return backToListMsg{} }
			}
			return m, nil
		}

		// If we have results, tab navigation is active.
		if m.summary != nil {
			switch {
			case key.Matches(v, m.keymap.back):
				return m, func() tea.Msg { return backToListMsg{} }
			case key.Matches(v, m.keymap.nextTab):
				m.tab = (m.tab + 1) % 5
				m.refreshViewport()
				return m, nil
			case key.Matches(v, m.keymap.run): // ask for the next target
				m.summary, m.err = nil, nil
				return m, textinput.Blink
			case key.Matches(v, m.keymap.prevTab):
				if m.tab == 0 {
					m.tab = 4
				} else {
					m.tab--
				}
				m.refreshViewport()
				return m, nil
			}
			// Let viewport handle j/k scrolling.
			break
		}

		// No results yet — target input is active.
		if m.scopeBlocked {
			switch {
			case key.Matches(v, key.NewBinding(key.WithKeys("y", "Y"))):
				m.scopeBlocked = false
				target := strings.TrimSpace(m.target.Value())
				if target == "" {
					return m, nil
				}
				m.loading = true
				m.progress = nil
				return m, tea.Batch(
					m.spinner.Tick,
					func() tea.Msg { return reconRunMsg{target: target} },
				)
			case key.Matches(v, key.NewBinding(key.WithKeys("n", "N", "esc"))):
				m.scopeBlocked = false
				return m, nil
			}
			return m, nil
		}
		switch {
		case v.String() == "esc": // "q" is a letter here
			return m, func() tea.Msg { return backToListMsg{} }
		case key.Matches(v, m.keymap.run):
			target := strings.TrimSpace(m.target.Value())
			if target == "" {
				return m, nil
			}
			if m.scopeSvc != nil {
				u := &url.URL{Scheme: "https", Host: target}
				if full, err := url.Parse(target); err == nil && full.Host != "" {
					u = full
				}
				if st := m.scopeSvc.Status(u); st != model.ScopeInScope {
					m.scopeBlocked = true
					return m, nil
				}
			}
			m.loading = true
			m.progress = nil
			return m, tea.Batch(
				m.spinner.Tick,
				func() tea.Msg { return reconRunMsg{target: target} },
			)
		}

		// Delegate to textinput for typing.
		var ticmd tea.Cmd
		m.target, ticmd = m.target.Update(mgs)
		cmds = append(cmds, ticmd)

	case tea.PasteMsg:
		if m.summary == nil && !m.loading && !m.scopeBlocked {
			var cmd tea.Cmd
			m.target, cmd = m.target.Update(mgs)
			return m, cmd
		}
		return m, nil

	case reconResultMsg:
		m.loading = false
		m.err = v.err
		m.summary = v.summary
		if m.summary != nil {
			m.tab = reconTabSummary
			m.refreshViewport()
		}
		return m, nil

	case recon.ProgressUpdate:
		m.progress = &v
		return m, nil
	}

	// Spinner and viewport updates.
	var spcmd, vpcmd tea.Cmd
	m.spinner, spcmd = m.spinner.Update(mgs)
	m.viewport, vpcmd = m.viewport.Update(mgs)
	cmds = append(cmds, spcmd, vpcmd)

	return m, tea.Batch(cmds...)
}

func (m *ReconModel) refreshViewport() {
	content := m.renderTab()
	m.viewport.SetContent(content)
}

func (m ReconModel) View() tea.View {
	header := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39")).
		Width(m.width).Align(lipgloss.Center).
		Render(" Ouroboros — Recon Intelligence")
	var tabBar string
	if m.summary != nil {
		var tabs []string
		for i, name := range reconTabNames {
			style := lipgloss.NewStyle().Padding(0, 2)
			if reconTab(i) == m.tab {
				style = style.Bold(true).Foreground(lipgloss.Color("39")).Background(lipgloss.Color("235"))
			} else {
				style = style.Foreground(lipgloss.Color("240"))
			}
			tabs = append(tabs, style.Render(name))
		}
		tabBar = lipgloss.JoinHorizontal(lipgloss.Left, tabs...)
	}

	var body string
	switch {
	case m.loading:
		progTxt := "starting providers..."
		if m.progress != nil {
			progTxt = fmt.Sprintf("%s: %s", m.progress.Provider, m.progress.Status)
			if m.progress.Error != nil {
				progTxt += " - " + sanitizeForTUI(m.progress.Error.Error())
			}
		}
		body = m.spinner.View() + " " + progTxt
	case m.scopeBlocked:
		body = lipgloss.NewStyle().Foreground(lipgloss.Color("196")).Bold(true).Render("OUT OF SCOPE — press Y to run anyway, N to cancel")
	case m.summary == nil:
		input := lipgloss.NewStyle().Margin(1, 0).Render("Target: " + m.target.View())
		body = lipgloss.JoinVertical(lipgloss.Left, input, "\nenter: run recon  esc: back")
		if m.err != nil {
			body += "\n\n" + stErr.Render("Recon failed: "+sanitizeForTUI(m.err.Error()))
		}
	default:
		body = m.viewport.View()
	}

	footer := lipgloss.NewStyle().Foreground(lipgloss.Color("240")).Render(
		"enter: new target  tab/shift+tab: tabs  q: back")

	sections := []string{header}
	if tabBar != "" {
		sections = append(sections, tabBar)
	}
	sections = append(sections, body)
	if m.summary != nil {
		sections = append(sections, footer)
	}

	return tea.View{Content: lipgloss.JoinVertical(lipgloss.Left, sections...), AltScreen: true}
}

func (m ReconModel) renderTab() string {
	if m.summary == nil {
		return ""
	}
	switch m.tab {
	case reconTabSummary:
		return renderReconSummary(m.summary, m.err)
	case reconTabHosts:
		return renderReconHosts(m.summary, m.scopeSvc)
	case reconTabEndpoints:
		return renderReconEndpoints(m.summary)
	case reconTabTech:
		return renderReconTech(m.summary)
	case reconTabVulns:
		return renderReconVulns(m.summary)
	}
	return ""
}

func renderReconSummary(s *recon.ReconSummary, runErr error) string {
	var b strings.Builder
	b.WriteString(lipgloss.NewStyle().Bold(true).Render("Recon Summary"))
	b.WriteString("\n\n")
	if runErr != nil {
		b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196")).
			Render("Recon could not collect results"))
		b.WriteString("\n")
		b.WriteString(sanitizeForTUI(runErr.Error()))
		b.WriteString("\n\n")
	}
	b.WriteString(fmt.Sprintf("Target:       %s\n", sanitizeForTUI(s.Target)))
	b.WriteString(fmt.Sprintf("Hosts:        %d\n", s.HostCount()))
	b.WriteString(fmt.Sprintf("Endpoints:    %d (%d interesting)\n", s.EndpointCount(), len(s.InterestingEndpoints())))
	b.WriteString(fmt.Sprintf("Technologies: %d\n", s.TechCount()))
	b.WriteString(fmt.Sprintf("Vulns:        %d\n", s.VulnCount()))
	b.WriteString(fmt.Sprintf("Created:      %s\n", s.CreatedAt.Local().Format("2006-01-02 15:04:05")))

	if len(s.Providers) > 0 {
		b.WriteString("\n")
		b.WriteString(lipgloss.NewStyle().Bold(true).Render("Provider Status"))
		b.WriteString("\n")
		for _, provider := range s.Providers {
			b.WriteString(fmt.Sprintf("  [%s] %s — %d findings", provider.Status, provider.Name, provider.Findings))
			if provider.Error != "" {
				b.WriteString(": " + sanitizeForTUI(provider.Error))
			}
			b.WriteString("\n")
		}
	}
	interesting := s.InterestingEndpoints()
	if len(interesting) > 0 {
		b.WriteString("\n")
		b.WriteString(lipgloss.NewStyle().Bold(true).Render("Top Interesting Endpoints"))
		b.WriteString("\n\n")
		const shown = 20
		top := s.SortedEndpoints()[:min(shown, len(interesting))]
		for _, e := range top {
			b.WriteString(fmt.Sprintf("  [%s] %s\n", e.Category, sanitizeForTUI(e.URL)))
		}
		if n := len(interesting) - len(top); n > 0 {
			b.WriteString(fmt.Sprintf("  ... and %d more\n", n))
		}
	}
	return b.String()
}

func renderReconHosts(s *recon.ReconSummary, sc scope.Service) string {
	var b strings.Builder
	b.WriteString(lipgloss.NewStyle().Bold(true).Render(fmt.Sprintf("Hosts (%d)", s.HostCount())))
	b.WriteString("\n\n")
	if len(s.Hosts) == 0 {
		b.WriteString("No hosts discovered.\n")
		return b.String()
	}
	for _, h := range s.Hosts {
		badge := "?"
		if sc != nil {
			u := &url.URL{Scheme: "https", Host: h.Hostname}
			switch sc.Status(u) {
			case model.ScopeInScope:
				badge = "IN"
			case model.ScopeOutOfScope:
				badge = "OUT"
			}
		}
		srcs := make([]string, len(h.Sources))
		for i, src := range h.Sources {
			srcs[i] = string(src)
		}
		b.WriteString(fmt.Sprintf("  [%s] %s  [%s]\n", badge, sanitizeForTUI(h.Hostname), strings.Join(srcs, ", ")))
	}
	return b.String()
}

func renderReconEndpoints(s *recon.ReconSummary) string {
	var b strings.Builder
	sorted := s.SortedEndpoints()
	b.WriteString(lipgloss.NewStyle().Bold(true).Render(fmt.Sprintf("Endpoints (%d)", s.EndpointCount())))
	b.WriteString("\n\n")
	if len(sorted) == 0 {
		b.WriteString("No endpoints discovered.\n")
		return b.String()
	}
	for _, e := range sorted {
		b.WriteString(fmt.Sprintf("  [%s] %s\n", e.Category, sanitizeForTUI(e.URL)))
	}
	return b.String()
}

func renderReconTech(s *recon.ReconSummary) string {
	var b strings.Builder
	b.WriteString(lipgloss.NewStyle().Bold(true).Render(fmt.Sprintf("Technologies (%d)", s.TechCount())))
	b.WriteString("\n\n")
	if len(s.Technologies) == 0 {
		b.WriteString("No technologies detected.\n")
		return b.String()
	}
	for _, t := range s.Technologies {
		ver := t.Version
		if ver == "" {
			ver = "?"
		}
		b.WriteString(fmt.Sprintf("  %s %s  (host: %s, src: %s)\n", sanitizeForTUI(t.Name), sanitizeForTUI(ver), sanitizeForTUI(t.Host), t.Source))
	}
	return b.String()
}

func renderReconVulns(s *recon.ReconSummary) string {
	var b strings.Builder
	b.WriteString(lipgloss.NewStyle().Bold(true).Render(fmt.Sprintf("Potential Vulnerabilities (%d)", s.VulnCount())))
	b.WriteString("\n\n")
	if len(s.Vulnerabilities) == 0 {
		b.WriteString("No known vulnerabilities found.\n")
		return b.String()
	}
	for _, v := range s.Vulnerabilities {
		cve := v.CVE
		if cve == "" {
			cve = "N/A"
		}
		b.WriteString(fmt.Sprintf("  %s: %s\n", sanitizeForTUI(cve), sanitizeForTUI(v.Title)))
		if v.ExploitRef != "" {
			b.WriteString(fmt.Sprintf("    exploit: %s\n", sanitizeForTUI(v.ExploitRef)))
		}
	}
	return b.String()
}
