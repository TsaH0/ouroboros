package store

import (
	"strings"
	"unicode/utf8"

	"github.com/TsaH0/ouroboros/internal/httpenc"
	"github.com/TsaH0/ouroboros/internal/model"
)

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// ftsMaxBody bounds the body text indexed per message.
const ftsMaxBody = 256 << 10

// ftsText renders a message's headers and textual body, decompressed, for the
// FTS index.
// Binary bodies are not indexed.
func ftsText(m *model.Message) string {
	if m == nil {
		return ""
	}
	var b strings.Builder
	for k, vs := range m.Headers {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	body := httpenc.Text(m.Headers, m.Body, ftsMaxBody+1)
	if len(body) > ftsMaxBody {
		body = httpenc.TrimPartialRune(body[:ftsMaxBody])
	}
	if utf8.Valid(body) {
		b.Write(body)
	}
	return b.String()
}
