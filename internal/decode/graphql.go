package decode

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

type graphqlRequest struct {
	Query         string          `json:"query"`
	OperationName string          `json:"operationName"`
	Variables     json.RawMessage `json:"variables"`
	Extensions    struct {
		PersistedQuery struct {
			Hash string `json:"sha256Hash"`
		} `json:"persistedQuery"`
	} `json:"extensions"`
}

// graphqlJSON decodes a GraphQL-over-HTTP request, single or batched. JSON that
// merely has a "query" field, as many search APIs do, is left alone.
func graphqlJSON(data []byte) (View, bool) {
	data = bytes.TrimSpace(data)
	if !bytes.Contains(data, []byte(`"query"`)) && !bytes.Contains(data, []byte(`"persistedQuery"`)) {
		return View{}, false
	}
	if data[0] == '[' {
		var batch []graphqlRequest
		if json.Unmarshal(data, &batch) != nil || len(batch) == 0 {
			return View{}, false
		}
		texts := make([]string, len(batch))
		for i, r := range batch {
			v, ok := r.view()
			if !ok {
				return View{}, false
			}
			texts[i] = fmt.Sprintf("# request %d\n%s", i+1, v.Text)
		}
		return View{Kind: fmt.Sprintf("GraphQL batch of %d", len(batch)), Text: strings.Join(texts, "\n\n")}, true
	}
	var r graphqlRequest
	if json.Unmarshal(data, &r) != nil {
		return View{}, false
	}
	return r.view()
}

// GraphQLURL decodes a GraphQL request sent with GET.
func GraphQLURL(rawURL string) (View, bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return View{}, false
	}
	q := u.Query()
	r := graphqlRequest{Query: q.Get("query"), OperationName: q.Get("operationName"), Variables: json.RawMessage(q.Get("variables"))}
	_ = json.Unmarshal([]byte(q.Get("extensions")), &r.Extensions)
	return r.view()
}

func (r graphqlRequest) view() (View, bool) {
	var text string
	hash := r.Extensions.PersistedQuery.Hash
	switch {
	case r.Query != "":
		formatted, ok := FormatGraphQL(r.Query)
		if !ok {
			return View{}, false
		}
		text = formatted
	case hash == "":
		return View{}, false
	}
	if hash != "" {
		text = strings.TrimSpace(text + "\n\nPersisted query: " + hash)
	}
	if v := bytes.TrimSpace(r.Variables); len(v) > 0 && string(v) != "null" && string(v) != "{}" {
		text += "\n\nVariables:\n" + indentJSON(v)
	}
	return View{Kind: strings.TrimSpace("GraphQL " + r.OperationName), Text: text}, true
}

// maxGraphQLDepth bounds indentation, which grows the output with every level.
const maxGraphQLDepth = 200

// FormatGraphQL lays out a GraphQL document, one field per line. Only
// whitespace and optional commas change. ok is false when q does not look like
// an executable document with balanced brackets.
func FormatGraphQL(q string) (string, bool) {
	if len(q) > maxOutput {
		return "", false // laying it out would stall the caller
	}
	tokens, ok := graphqlTokens(q)
	if !ok {
		return "", false
	}
	first := ""
	for _, t := range tokens {
		if t[0] != '#' && t != "," {
			first = t
			break
		}
	}
	switch first {
	case "{", "query", "mutation", "subscription", "fragment":
	default:
		return "", false
	}

	var b output
	var open []byte // brackets not closed yet
	depth := 0      // selection sets among them
	braces := false
	prev, before := "", "" // the last two tokens
	newline := func() { b.add("\n", strings.Repeat("  ", depth)) }
	for _, t := range tokens {
		inArgs := len(open) > depth
		if t == "," && !inArgs {
			continue
		}
		switch t {
		case "{", "(", "[":
			open = append(open, t[0])
		case "}", ")", "]":
			want := map[string]byte{"}": '{', ")": '(', "]": '['}[t]
			if len(open) == 0 || open[len(open)-1] != want {
				return "", false
			}
			open = open[:len(open)-1]
		}
		if t == "{" && !inArgs || t == "}" && !inArgs {
			if t == "}" {
				depth--
				newline()
			} else if prev != "" {
				if prev[0] == '#' || prev == "{" || prev == "}" {
					newline()
				} else {
					b.add(" ")
				}
			}
		} else {
			switch {
			case prev == "":
			case prev[0] == '#':
				newline()
			case inArgs || t == ")":
				if argSpace(prev, t) {
					b.add(" ")
				}
			case t == "(" || t == ":" || prev == "@" || prev == "$":
			case prev == "...":
				if t == "on" || t == "@" {
					b.add(" ")
				}
			case prev == ":" || t == "@" || prev == "on" && before == "...":
				b.add(" ")
			case depth > 0:
				newline()
			case prev == "}":
				b.add("\n\n")
			default:
				b.add(" ")
			}
		}
		b.add(t)
		if t == "{" && !inArgs {
			depth++
			braces = true
			if depth > maxGraphQLDepth {
				return "", false
			}
		}
		before, prev = prev, t
	}
	return b.text(), len(open) == 0 && braces
}

// argSpace reports whether a space goes between two tokens inside arguments.
func argSpace(prev, t string) bool {
	switch prev {
	case "(", "[", "{", "$", "@", "...":
		return false
	}
	switch t {
	case ")", "]", "}", ":", ",", "!", "(":
		return false
	}
	return true
}

// graphqlTokens splits q; ok is false for characters GraphQL does not have.
func graphqlTokens(q string) (tokens []string, ok bool) {
	for q != "" {
		n := 0
		switch c := q[0]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			q = q[1:]
			continue
		case strings.HasPrefix(q, "\ufeff"):
			q = q[len("\ufeff"):]
			continue
		case strings.HasPrefix(q, "..."):
			n = 3
		case strings.IndexByte("{}()[]:,!$@=|&", c) >= 0:
			n = 1
		case c == '#':
			if n = strings.IndexAny(q, "\r\n"); n < 0 {
				n = len(q)
			}
		case strings.HasPrefix(q, `"""`):
			n = 3
			for !strings.HasPrefix(q[n:], `"""`) {
				if n >= len(q) {
					return nil, false
				}
				if strings.HasPrefix(q[n:], `\"""`) {
					n += 3
				}
				n++
			}
			n += 3
		case c == '"':
			for n = 1; ; n++ {
				if n >= len(q) || q[n] == '\n' || q[n] == '\r' {
					return nil, false
				}
				if q[n] == '\\' {
					n++
				} else if q[n] == '"' {
					n++
					break
				}
			}
		default:
			for n < len(q) && isWord(q[n]) {
				n++
			}
			if n == 0 {
				return nil, false
			}
		}
		if n > len(q) {
			return nil, false
		}
		tokens = append(tokens, q[:n])
		q = q[n:]
	}
	return tokens, true
}

// isWord covers names and numbers.
func isWord(c byte) bool {
	return c == '_' || c == '-' || c == '+' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
