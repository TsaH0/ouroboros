package decode

import (
	"fmt"
	"strings"
)

// sse splits a server-sent event stream into its events.
func sse(data []byte) (View, bool) {
	s := strings.TrimPrefix(string(data), "\ufeff")
	s = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s)
	var (
		b      output
		lines  []string // data of the event being read
		name   string
		extra  string // id and retry
		n      int
		opened bool
	)
	finish := func(note string) {
		if !opened {
			return
		}
		n++
		title := "message"
		if name != "" {
			title = "event: " + name
		}
		b.add(fmt.Sprintf("#%d %s%s%s\n", n, title, extra, note))
		if len(lines) > 0 {
			b.add(indentJSON([]byte(strings.Join(lines, "\n"))), "\n")
		}
		b.add("\n")
		lines, name, extra, opened = nil, "", "", false
	}
	for line := range strings.SplitSeq(s, "\n") {
		if line == "" {
			finish("")
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "data":
			lines = append(lines, value)
		case "event":
			name = value
		case "id", "retry":
			extra += " · " + field + ": " + value
		default: // a comment, often a keep-alive, or an unknown field
			continue
		}
		opened = true
	}
	// Without a blank line a client would not have delivered the event.
	if !strings.HasSuffix(s, "\n\n") {
		finish(" (not finished)")
	}
	if n == 0 {
		return View{}, false
	}
	kind := fmt.Sprintf("%d server-sent events", n)
	if n == 1 {
		kind = "1 server-sent event"
	}
	return View{Kind: kind, Text: b.text()}, true
}
