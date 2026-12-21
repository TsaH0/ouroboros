package tui

import (
	"bytes"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strings"

	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/proxy"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/scope"
)

// Fields of requestEditor, in tab order.
const (
	fieldMethod = iota
	fieldURL
	fieldHeaders
	fieldBody
	fieldCount
)

// requestEditor is the method/URL/headers/body form shared by the Repeater
// and the intercept editor. Text widgets cannot hold every byte sequence, so
// fields the user did not change return the loaded bytes, not widget text.
type requestEditor struct {
	methodIn  textinput.Model
	urlIn     textinput.Model
	headersIn textarea.Model
	bodyIn    textarea.Model
	focusIdx  int

	loaded       *model.Message // request the form was filled from
	shownHeaders string         // widget text right after loading
	shownBody    string
	bodyLock     string // why the body cannot be edited here; "" = editable
}

func newRequestEditor(req *model.Message, truncated bool) requestEditor {
	e := requestEditor{
		methodIn: textinput.New(), urlIn: textinput.New(),
		headersIn: textarea.New(), bodyIn: textarea.New(),
	}
	e.methodIn.Placeholder = "GET"
	e.urlIn.Placeholder = "https://example.com/api"
	e.headersIn.Placeholder = "Content-Type: application/json"
	e.bodyIn.Placeholder = `{"key": "value"}`
	e.load(req, truncated)
	return e
}

// load fills the form. truncated says req.Body is only the captured prefix.
func (e *requestEditor) load(req *model.Message, truncated bool) {
	if req == nil {
		req = &model.Message{}
	}
	e.loaded = req
	e.methodIn.SetValue(req.Method)
	e.urlIn.SetValue(req.URL)
	e.headersIn.SetValue(renderHeadersForEdit(req.Headers))
	e.bodyIn.SetValue(string(req.Body))
	e.shownHeaders, e.shownBody = e.headersIn.Value(), e.bodyIn.Value()

	e.bodyLock = ""
	switch {
	case truncated:
		e.bodyLock = "body longer than the capture limit; only its start was captured"
	case e.shownBody != strings.ReplaceAll(string(req.Body), "\t", "    "):
		e.bodyLock = "body has bytes this editor would change; use ctrl+e ($EDITOR)"
	}
}

func (e *requestEditor) headers() map[string][]string {
	if e.headersIn.Value() == e.shownHeaders && e.loaded.Headers != nil {
		return e.loaded.Headers
	}
	return parseHeaders(e.headersIn.Value())
}

func (e *requestEditor) body() []byte {
	if e.bodyIn.Value() == e.shownBody && e.loaded.Body != nil {
		return e.loaded.Body
	}
	return []byte(e.bodyIn.Value())
}

// edits returns the request as currently edited.
func (e *requestEditor) edits() repeater.Edits {
	return repeater.Edits{
		Method:  strings.TrimSpace(e.methodIn.Value()),
		URL:     strings.TrimSpace(e.urlIn.Value()),
		Headers: e.headers(),
		Body:    e.body(),
	}
}

func (e *requestEditor) blur() {
	e.methodIn.Blur()
	e.urlIn.Blur()
	e.headersIn.Blur()
	e.bodyIn.Blur()
}

// focusField gives the text cursor to the selected field.
func (e *requestEditor) focusField() {
	e.blur()
	switch e.focusIdx {
	case fieldMethod:
		e.methodIn.Focus()
	case fieldURL:
		e.urlIn.Focus()
	case fieldHeaders:
		e.headersIn.Focus()
	case fieldBody:
		e.bodyIn.Focus()
	}
}

// updateField passes m to the selected field. A locked body ignores typing
// and pasting.
func (e *requestEditor) updateField(m tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	switch e.focusIdx {
	case fieldMethod:
		e.methodIn, cmd = e.methodIn.Update(m)
	case fieldURL:
		e.urlIn, cmd = e.urlIn.Update(m)
	case fieldHeaders:
		e.headersIn, cmd = e.headersIn.Update(m)
	case fieldBody:
		if e.bodyLock == "" {
			e.bodyIn, cmd = e.bodyIn.Update(m)
		}
	}
	return cmd
}

// fieldLabel renders the label of field idx, marked when it is selected.
func (e *requestEditor) fieldLabel(idx int) string {
	name := [fieldCount]string{"Method:", "URL:", "Headers:", "Body:"}[idx]
	note := ""
	if idx == fieldBody && e.bodyLock != "" {
		note = stWarn.Render("  read-only: " + e.bodyLock)
	}
	if e.focusIdx == idx {
		return stInsert.Render("▶ "+name) + note
	}
	return lipgloss.NewStyle().Width(10).Render(name) + note
}

// interceptEdits reduces edits of a paused flow to the fields that differ
// from what was captured, so untouched parts are forwarded byte for byte. It
// fails if the edits cannot be forwarded: the URL leaves the scope, or the
// body was only partly captured.
func interceptEdits(paused *model.Flow, e repeater.Edits, sc *scope.Manager) (*msg.EditedRequest, error) {
	out := &msg.EditedRequest{}
	req := paused.Request
	if req == nil {
		req = &model.Message{}
	}
	if e.Method != req.Method {
		out.Method = e.Method
	}
	if e.URL != "" && e.URL != req.URL {
		base, err := url.Parse(req.URL)
		if err != nil {
			return nil, fmt.Errorf("captured URL: %w", err)
		}
		if base.Host == "" {
			base.Scheme, base.Host = paused.Scheme, paused.Host
		}
		var svc scope.Service
		if sc != nil {
			svc = sc
		}
		if _, err := proxy.ResolveEditedURL(svc, base, e.URL); err != nil {
			return nil, err
		}
		out.URL = e.URL
	}
	if e.Headers != nil && !maps.EqualFunc(e.Headers, req.Headers, slices.Equal[[]string]) {
		out.Headers = e.Headers
	}
	if e.Body != nil && !bytes.Equal(e.Body, req.Body) {
		if paused.HasTag(model.TagRequestTruncated) {
			return nil, fmt.Errorf("the body cannot be edited: it is longer than the capture limit")
		}
		out.Body = e.Body
	}
	return out, nil
}

// renderHeadersForEdit writes headers one per line, sorted by name.
func renderHeadersForEdit(h map[string][]string) string {
	var b strings.Builder
	for _, k := range sortedHeaderNames(h) {
		for _, v := range h[k] {
			b.WriteString(k + ": " + v + "\n")
		}
	}
	return b.String()
}

// parseHeaders reads "Name: value" lines and skips lines without a colon.
func parseHeaders(s string) map[string][]string {
	h := make(map[string][]string)
	for _, line := range strings.Split(s, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if name = strings.TrimSpace(name); !ok || name == "" {
			continue
		}
		h[name] = append(h[name], strings.TrimSpace(value))
	}
	return h
}

// sortedHeaderNames returns header names in a stable, case-insensitive order
// so a flow renders the same way every time it is opened.
func sortedHeaderNames(h map[string][]string) []string {
	names := slices.Collect(maps.Keys(h))
	sort.Slice(names, func(i, j int) bool {
		li, lj := strings.ToLower(names[i]), strings.ToLower(names[j])
		if li != lj {
			return li < lj
		}
		return names[i] < names[j]
	})
	return names
}
