// Package decode turns structured message bodies into text a person can read:
// GraphQL requests, server-sent events, and protobuf and gRPC messages, for
// which no schema is needed. Input comes from the network: work and output are
// bounded, and a damaged or cut-off body shows as much as could be read. The
// text may hold control characters; callers sanitise it for display.
package decode

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// Limits on the input decoded and the text produced for one body.
const (
	maxInput  = 1 << 20
	maxOutput = 256 << 10
)

// View is the readable form of a body.
type View struct {
	Kind string // what the body is, e.g. "GraphQL GetUser"
	Text string
}

// Body decodes a message body by its Content-Type; ok is false when the body
// is of no known kind. Content-Encoding must already be undone.
func Body(headers map[string][]string, data []byte) (v View, ok bool) {
	if len(data) == 0 {
		return View{}, false
	}
	data = data[:min(len(data), maxInput)]
	mime, _, _ := strings.Cut(strings.ToLower(header(headers, "Content-Type")), ";")
	mime = strings.TrimSpace(mime)
	switch {
	case mime == "text/event-stream":
		return sse(data)
	case strings.HasPrefix(mime, "application/grpc"):
		return grpc(mime, header(headers, "Grpc-Encoding"), data)
	case strings.HasSuffix(mime, "protobuf") || strings.HasSuffix(mime, "+proto"):
		text, ok := Protobuf(data)
		return View{Kind: "protobuf", Text: text}, ok
	case mime == "application/graphql":
		text, ok := FormatGraphQL(string(data))
		return View{Kind: "GraphQL", Text: text}, ok
	case strings.Contains(mime, "json"):
		return graphqlJSON(data)
	}
	return View{}, false
}

func header(h map[string][]string, name string) string {
	for k, vs := range h {
		if strings.EqualFold(k, name) && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

// indentJSON returns data indented, or unchanged when it is not JSON.
func indentJSON(data []byte) string {
	var out bytes.Buffer
	if t := bytes.TrimSpace(data); len(t) > 0 && (t[0] == '{' || t[0] == '[') && json.Indent(&out, t, "", "  ") == nil {
		return out.String()
	}
	return string(data)
}

// output collects text up to maxOutput bytes.
type output struct {
	strings.Builder
	full bool
}

func (o *output) add(parts ...string) {
	for _, s := range parts {
		if room := maxOutput - o.Len(); len(s) > room {
			for room > 0 && !utf8.RuneStart(s[room]) {
				room--
			}
			s, o.full = s[:max(0, room)], true
		}
		o.WriteString(s)
		if o.full {
			return
		}
	}
}

func (o *output) text() string {
	s := strings.TrimRight(o.String(), "\n")
	if o.full {
		s += "\n… the rest is not shown"
	}
	return s
}
