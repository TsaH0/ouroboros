package tui

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/codec"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// ------------------------------------------------------------- Inspector --

// inspectorView decodes everything interesting in one flow: query and body
// parameters, cookies, auth headers and JWTs, with smart decodings.
type inspectorView struct {
	toolBase
	flow   *model.Flow
	lines  []string
	scroll int
}

func newInspectorView(f *model.Flow, id string) *inspectorView {
	v := &inspectorView{toolBase: toolBase{id: id}, flow: f}
	v.lines = strings.Split(renderInspector(f), "\n")
	return v
}

func (v *inspectorView) Title() string    { return "Inspector" }
func (v *inspectorView) HelpText() string { return "j/k: scroll  q/esc: close" }
func (v *inspectorView) IsEditing() bool  { return false }
func (v *inspectorView) SelectedFlow() *model.Flow {
	return v.flow
}

func (v *inspectorView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	if k, ok := m.(tea.KeyPressMsg); ok {
		switch k.String() {
		case "j", "down":
			v.scroll = min(v.scroll+1, max(0, len(v.lines)-1))
		case "k", "up":
			v.scroll = max(0, v.scroll-1)
		case "q", "esc":
			return v, func() tea.Msg { return backToListMsg{} }
		}
	}
	return v, nil
}

func (v *inspectorView) View() string {
	h := max(3, v.height)
	end := min(len(v.lines), v.scroll+h)
	return strings.Join(v.lines[v.scroll:end], "\n")
}

func inspectValue(b *strings.Builder, name, value string) {
	fmt.Fprintf(b, "  %s = %s\n", stHeader.Render(sanitizeForTUI(name)), sanitizeForTUI(truncate(value, 200)))
	guesses := codec.Smart(value)
	for _, k := range sortedKeys(guesses) {
		g := strings.ReplaceAll(guesses[k], "\n", " ")
		fmt.Fprintf(b, "      %s %s\n", stMuted.Render(k+" →"), sanitizeForTUI(truncate(g, 200)))
	}
}

func renderInspector(f *model.Flow) string {
	var b strings.Builder
	if f == nil || f.Request == nil {
		return "No flow selected."
	}
	b.WriteString(stTitle.Render("Inspector") + "  " + renderMethodBadge(f.Request.Method) + " " + sanitizeForTUI(f.Request.URL) + "\n")
	meta := []string{"source: " + string(f.EffectiveSource())}
	if f.Protocol != "" {
		meta = append(meta, "proto: "+string(f.Protocol))
	}
	if f.Duration > 0 {
		meta = append(meta, "time: "+f.Duration.Round(1e6).String())
	}
	if f.TLS != nil {
		meta = append(meta, fmt.Sprintf("tls: %s %s sni=%s alpn=%s", f.TLS.Version, f.TLS.CipherSuite, f.TLS.ServerName, f.TLS.ALPN))
	}
	if len(f.Tags) > 0 {
		meta = append(meta, "tags: "+strings.Join(f.Tags, ","))
	}
	b.WriteString(stMuted.Render(sanitizeForTUI(strings.Join(meta, " · "))) + "\n")
	if f.Notes != "" {
		b.WriteString(stWarn.Render("notes: ") + sanitizeForTUI(f.Notes) + "\n")
	}
	if u, err := url.Parse(f.Request.URL); err == nil && u.RawQuery != "" {
		b.WriteString("\n" + stTitle.Render("Query parameters") + "\n")
		q := u.Query()
		for _, k := range sortedKeys(q) {
			for _, val := range q[k] {
				inspectValue(&b, k, val)
			}
		}
	}
	ct := strings.ToLower(headerGet(f.Request.Headers, "Content-Type"))
	if strings.Contains(ct, "x-www-form-urlencoded") {
		if vals, err := url.ParseQuery(string(f.Request.DecodedBody())); err == nil && len(vals) > 0 {
			b.WriteString("\n" + stTitle.Render("Body parameters") + "\n")
			for _, k := range sortedKeys(vals) {
				for _, val := range vals[k] {
					inspectValue(&b, k, val)
				}
			}
		}
	}
	if c := headerGet(f.Request.Headers, "Cookie"); c != "" {
		b.WriteString("\n" + stTitle.Render("Request cookies") + "\n")
		for _, part := range strings.Split(c, ";") {
			name, val, _ := strings.Cut(strings.TrimSpace(part), "=")
			if name != "" {
				inspectValue(&b, name, val)
			}
		}
	}
	if a := headerGet(f.Request.Headers, "Authorization"); a != "" {
		b.WriteString("\n" + stTitle.Render("Authorization") + "\n")
		scheme, cred, _ := strings.Cut(a, " ")
		inspectValue(&b, scheme, cred)
		if jwt, err := codec.ParseJWT(cred); err == nil {
			b.WriteString("  " + stWarn.Render("JWT header: ") + sanitizeForTUI(fmt.Sprint(jwt.Header)) + "\n")
			b.WriteString("  " + stWarn.Render("JWT claims: ") + sanitizeForTUI(fmt.Sprint(jwt.Claims)) + "\n")
		}
	}
	if f.Response != nil {
		if sc := f.Response.Headers["Set-Cookie"]; len(sc) > 0 {
			b.WriteString("\n" + stTitle.Render("Response cookies") + "\n")
			for _, c := range sc {
				cookie, attrs, _ := strings.Cut(c, ";")
				name, val, _ := strings.Cut(cookie, "=")
				inspectValue(&b, name, val)
				lower := strings.ToLower(attrs)
				var missing []string
				for _, flag := range []string{"secure", "httponly", "samesite"} {
					if !strings.Contains(lower, flag) {
						missing = append(missing, flag)
					}
				}
				if len(missing) > 0 {
					b.WriteString("      " + stWarn.Render("missing: "+strings.Join(missing, ", ")) + "\n")
				}
			}
		}
		b.WriteString("\n" + stTitle.Render("Response") + "  " + renderStatusBadge(f.Response.StatusCode) +
			stMuted.Render(fmt.Sprintf("  %s · %s", sanitizeForTUI(headerGet(f.Response.Headers, "Content-Type")), formatByteSize(len(f.Response.Body)))) + "\n")
	}
	return b.String()
}

// --------------------------------------------------------------- Send-To --

type sendItem struct {
	key   string
	label string
	run   func(m *AppModel, f *model.Flow) tea.Cmd
}

// sendToMenu is the Ctrl+S overlay listing where a flow can go.
type sendToMenu struct {
	flow   *model.Flow
	items  []sendItem
	cursor int
}

func (m *AppModel) sendToItems() []sendItem {
	items := []sendItem{
		{"r", "Repeater (new tab)", func(m *AppModel, f *model.Flow) tea.Cmd { return m.sendToRepeater(f) }},
		{"f", "Fuzzer (try payloads in one position)", func(m *AppModel, f *model.Flow) tea.Cmd { return m.sendToFuzzer(f) }},
		{"a", "Comparer slot A (response)", func(m *AppModel, f *model.Flow) tea.Cmd { return m.sendToComparer(0, f, false) }},
		{"b", "Comparer slot B (response)", func(m *AppModel, f *model.Flow) tea.Cmd { return m.sendToComparer(1, f, false) }},
		{"A", "Comparer slot A (request)", func(m *AppModel, f *model.Flow) tea.Cmd { return m.sendToComparer(0, f, true) }},
		{"B", "Comparer slot B (request)", func(m *AppModel, f *model.Flow) tea.Cmd { return m.sendToComparer(1, f, true) }},
		{"d", "Decoder (request body)", func(m *AppModel, f *model.Flow) tea.Cmd { return m.sendToDecoder(f.Request) }},
		{"D", "Decoder (response body)", func(m *AppModel, f *model.Flow) tea.Cmd { return m.sendToDecoder(f.Response) }},
		{"s", "Sequencer (token from Set-Cookie)", func(m *AppModel, f *model.Flow) tea.Cmd { return m.sendToSequencer(f) }},
		{"i", "Inspector", func(m *AppModel, f *model.Flow) tea.Cmd { return m.openInspector(f) }},
		{"e", "Edit in $EDITOR → Repeater", func(m *AppModel, f *model.Flow) tea.Cmd { return m.editFlowInEditor(f, editTargetNewTab) }},
		{"c", "Copy as cURL", func(m *AppModel, f *model.Flow) tea.Cmd {
			return toast("%s", copyCurlNote(buildCurlFromFlow(f)))
		}},
	}
	if m.eng != nil {
		n := 0
		for _, x := range m.eng.Ext.Extensions() {
			for _, a := range x.Actions() {
				n++
				if n > 9 {
					break
				}
				extName, action := x.Name, a
				items = append(items, sendItem{strconv.Itoa(n), "Extension: " + extName + " · " + action, func(m *AppModel, f *model.Flow) tea.Cmd {
					out, err := m.eng.RunExtensionAction(extName, action, f)
					if err != nil {
						return toast("✗ %s: %v", action, err)
					}
					return m.showText(action, out)
				}})
			}
		}
	}
	return items
}

func (m *AppModel) openSendTo() tea.Cmd {
	src := m.focusedFlowSource()
	if src == nil {
		return toast("Nothing selected to send")
	}
	f := src.SelectedFlow()
	if f == nil || f.Request == nil {
		return toast("Nothing selected to send")
	}
	m.sendTo = &sendToMenu{flow: f, items: m.sendToItems()}
	return nil
}

func (m *AppModel) handleSendToKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	menu := m.sendTo
	k := v.String()
	switch k {
	case "esc", "q", "ctrl+s":
		m.sendTo = nil
		return m, nil
	case "j", "down":
		menu.cursor = clampCursor(menu.cursor+1, len(menu.items))
		return m, nil
	case "k", "up":
		menu.cursor = clampCursor(menu.cursor-1, len(menu.items))
		return m, nil
	case "enter":
		return m, m.runSendTo(menu.items[menu.cursor], menu.flow)
	}
	for _, it := range menu.items {
		if it.key == k {
			return m, m.runSendTo(it, menu.flow)
		}
	}
	return m, nil
}

// runSendTo performs a menu action. The floating window closes first so the
// destination is visible.
func (m *AppModel) runSendTo(it sendItem, f *model.Flow) tea.Cmd {
	m.sendTo = nil
	m.closeFloating()
	return it.run(m, f)
}

func (m *AppModel) renderSendTo() string {
	var b strings.Builder
	b.WriteString(stTitle.Render("Send to…") + "  " + stMuted.Render(sanitizeForTUI(truncate(m.sendTo.flow.Request.URL, 60))) + "\n\n")
	for i, it := range m.sendTo.items {
		line := fmt.Sprintf(" %s  %s", stHeader.Render(it.key), it.label)
		if i == m.sendTo.cursor {
			line = stSel.Render(padRight(fmt.Sprintf(" %s  %s", it.key, it.label), 56))
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n" + stMuted.Render("key or enter: send  esc: cancel"))
	return b.String()
}

// ---------------------------------------------------------------- Editor --

type editTarget int

const (
	editTargetNewTab        editTarget = iota // open edited request in a new Repeater tab
	editTargetCurrentTab                      // replace the current Repeater tab's request
	editTargetResponse                        // forward the paused response as edited
	editTargetPausedRequest                   // forward the paused request as edited
)

// editorDoneMsg returns from $EDITOR.
type editorDoneMsg struct {
	target editTarget
	flow   *model.Flow
	data   []byte
	err    error
}

// editorCommand builds the editor process from $VISUAL / $EDITOR (default vi).
// The value is split into words like a shell does, so quoted paths with
// spaces work; a value that names an existing file is used as one word.
func editorCommand(path string) *exec.Cmd {
	var parts []string
	for _, name := range []string{"VISUAL", "EDITOR"} {
		ed := strings.TrimSpace(os.Getenv(name))
		if ed == "" {
			continue
		}
		if _, err := os.Stat(ed); err == nil {
			parts = []string{ed}
		} else {
			parts = splitWords(ed)
		}
		if len(parts) > 0 && parts[0] != "" {
			break
		}
		parts = nil
	}
	if len(parts) == 0 {
		parts = []string{"vi"}
	}
	return exec.Command(parts[0], append(parts[1:], path)...)
}

// splitWords splits s at unquoted white space. Single and double quotes group
// words and are removed; there are no escapes, so Windows paths stay intact.
func splitWords(s string) []string {
	var words []string
	var cur strings.Builder
	var quote rune
	inWord := false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			cur.WriteRune(r)
		case r == '"' || r == '\'':
			quote, inWord = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words
}

// openInEditor writes content to a private temp file, suspends the TUI while
// the editor runs, and reports the edited bytes.
func openInEditor(content []byte, target editTarget, f *model.Flow) tea.Cmd {
	tmp, err := os.CreateTemp("", "ouroboros-*.http")
	if err != nil {
		return func() tea.Msg { return editorDoneMsg{target: target, flow: f, err: err} }
	}
	path := tmp.Name()
	_, werr := tmp.Write(content)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr); err != nil {
		os.Remove(path)
		return func() tea.Msg { return editorDoneMsg{target: target, flow: f, err: err} }
	}
	return tea.ExecProcess(editorCommand(path), func(err error) tea.Msg {
		defer os.Remove(path)
		if err != nil {
			return editorDoneMsg{target: target, flow: f, err: fmt.Errorf("editor: %w", err)}
		}
		data, err := os.ReadFile(path)
		return editorDoneMsg{target: target, flow: f, data: dropEditorNewline(content, data), err: err}
	})
}

// dropEditorNewline removes the line break editors add to the end of a file,
// unless the text already ended with one: it would become part of the body.
func dropEditorNewline(before, after []byte) []byte {
	if bytes.HasSuffix(before, []byte("\n")) || !bytes.HasSuffix(after, []byte("\n")) {
		return after
	}
	return bytes.TrimSuffix(after[:len(after)-1], []byte("\r"))
}

func (m *AppModel) editFlowInEditor(f *model.Flow, target editTarget) tea.Cmd {
	if f == nil || f.Request == nil {
		return toast("Nothing to edit")
	}
	return openInEditor(f.Request.WireBytes(true), target, f)
}

// splitHeadBody splits raw HTTP text at the first blank line, accepting
// either CRLF or bare LF line endings (editors usually save LF).
func splitHeadBody(raw []byte) (head, body []byte) {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return raw[:i+2], raw[i+4:]
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return raw[:i+1], raw[i+2:]
	}
	return raw, nil
}

// parseEditedRequest turns edited raw text into a request message. A
// relative request-target is resolved against base's scheme and the Host
// header.
func parseEditedRequest(raw []byte, base *model.Flow) (*model.Message, error) {
	head, body := splitHeadBody(raw)
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(append(append([]byte{}, head...), '\r', '\n'))))
	if err != nil {
		return nil, fmt.Errorf("parse edited request: %w", err)
	}
	// http.ReadRequest drops the Host header when the target is a full URL.
	hostHeader := headerGet(parseHeaders(string(head)), "Host")
	target := req.RequestURI
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		scheme := "https"
		if base != nil && base.Scheme != "" {
			scheme = base.Scheme
		}
		host := hostHeader
		if base != nil && (host == "" || base.Request != nil && host == headerGet(base.Request.Headers, "Host")) {
			// An untouched Host header that differs from the URL is not where
			// the request goes.
			host = base.Host
			if base.Request != nil {
				if u, err := url.Parse(base.Request.URL); err == nil && u.Host != "" {
					host = u.Host
				}
			}
		}
		if host == "" {
			return nil, errors.New("edited request has no Host header")
		}
		target = scheme + "://" + host + target
	}
	h := map[string][]string{}
	for k, v := range req.Header {
		h[k] = v
	}
	// The Host header follows the URL unless they were made to differ.
	if u, err := url.Parse(target); hostHeader != "" && (err != nil || !strings.EqualFold(u.Host, hostHeader)) {
		h["Host"] = []string{hostHeader}
	}
	if _, ok := h["Content-Length"]; ok {
		h["Content-Length"] = []string{strconv.Itoa(len(body))}
	}
	return &model.Message{Method: req.Method, URL: target, HTTPVersion: req.Proto, Headers: h, Body: body}, nil
}

// parseEditedResponse turns edited raw text into an intercept edit.
func parseEditedResponse(raw []byte) (*msg.EditedResponse, error) {
	head, body := splitHeadBody(raw)
	line, rest, _ := bytes.Cut(head, []byte("\n"))
	fields := strings.Fields(string(line))
	if len(fields) < 2 {
		return nil, errors.New("status line must look like: HTTP/1.1 200 OK")
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code < 200 || code > 999 {
		return nil, fmt.Errorf("bad status code %q", fields[1])
	}
	h := map[string][]string{}
	for _, l := range strings.Split(string(rest), "\n") {
		l = strings.TrimRight(l, "\r")
		if name, val, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(name) != "" {
			k := http.CanonicalHeaderKey(strings.TrimSpace(name))
			h[k] = append(h[k], strings.TrimSpace(val))
		}
	}
	return &msg.EditedResponse{StatusCode: code, Headers: h, Body: body}, nil
}

// textView shows read-only text (extension action output).
type textView struct {
	toolBase
	title  string
	lines  []string
	scroll int
}

func (v *textView) Title() string    { return v.title }
func (v *textView) HelpText() string { return "j/k: scroll  q/esc: close" }
func (v *textView) IsEditing() bool  { return false }
func (v *textView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	if k, ok := m.(tea.KeyPressMsg); ok {
		switch k.String() {
		case "j", "down":
			v.scroll = min(v.scroll+1, max(0, len(v.lines)-1))
		case "k", "up":
			v.scroll = max(0, v.scroll-1)
		case "q", "esc":
			return v, func() tea.Msg { return backToListMsg{} }
		}
	}
	return v, nil
}
func (v *textView) View() string {
	end := min(len(v.lines), v.scroll+max(3, v.height))
	return strings.Join(v.lines[v.scroll:end], "\n")
}

func (m *AppModel) showText(title, text string) tea.Cmd {
	return m.openFloating(&textView{toolBase: toolBase{id: m.nextViewID("text")}, title: title, lines: strings.Split(sanitizeForTUI(text), "\n")})
}
