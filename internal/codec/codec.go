// Package codec implements the Decoder: named, composable transforms over
// bytes (encode, decode, hash) and a JWT inspector. It is used by the Decoder
// workspace, the Inspector drawer and extensions.
package codec

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxOutput bounds a transform's output (protects against gzip bombs).
const MaxOutput = 16 << 20

// Transform is one named step.
type Transform struct {
	Name string
	Desc string
	Fn   func([]byte) ([]byte, error)
}

var registry = map[string]Transform{}

func reg(name, desc string, fn func([]byte) ([]byte, error)) {
	registry[name] = Transform{Name: name, Desc: desc, Fn: fn}
}

func init() {
	reg("url-encode", "Percent-encode (query component)", func(b []byte) ([]byte, error) { return []byte(url.QueryEscape(string(b))), nil })
	reg("url-encode-all", "Percent-encode every byte", func(b []byte) ([]byte, error) {
		var sb strings.Builder
		for _, c := range b {
			fmt.Fprintf(&sb, "%%%02X", c)
		}
		return []byte(sb.String()), nil
	})
	reg("url-decode", "Percent-decode", func(b []byte) ([]byte, error) {
		s, err := url.QueryUnescape(string(b))
		return []byte(s), err
	})
	reg("html-encode", "Escape HTML special characters", func(b []byte) ([]byte, error) { return []byte(html.EscapeString(string(b))), nil })
	reg("html-decode", "Unescape HTML entities", func(b []byte) ([]byte, error) { return []byte(html.UnescapeString(string(b))), nil })
	reg("base64-encode", "Standard Base64", func(b []byte) ([]byte, error) { return []byte(base64.StdEncoding.EncodeToString(b)), nil })
	reg("base64-decode", "Base64 (standard or URL-safe, padding optional)", func(b []byte) ([]byte, error) { return decodeBase64(string(b)) })
	reg("base64url-encode", "URL-safe Base64 without padding", func(b []byte) ([]byte, error) { return []byte(base64.RawURLEncoding.EncodeToString(b)), nil })
	reg("hex-encode", "Lower-case hex", func(b []byte) ([]byte, error) { return []byte(hex.EncodeToString(b)), nil })
	reg("hex-decode", "Hex (spaces, colons and 0x ignored)", func(b []byte) ([]byte, error) {
		s := strings.NewReplacer(" ", "", ":", "", "\n", "", "\r", "", "\t", "", "0x", "", "0X", "").Replace(string(b))
		return hex.DecodeString(s)
	})
	reg("octal-encode", "Backslash octal escapes", func(b []byte) ([]byte, error) {
		var sb strings.Builder
		for _, c := range b {
			fmt.Fprintf(&sb, "\\%03o", c)
		}
		return []byte(sb.String()), nil
	})
	reg("octal-decode", "Decode backslash octal escapes", decodeOctal)
	reg("unicode-escape", "\\uXXXX escapes for non-ASCII", func(b []byte) ([]byte, error) {
		var sb strings.Builder
		for _, r := range string(b) {
			if r == '\\' {
				sb.WriteString(`\\`) // or the decoder could not tell it from an escape
			} else if r < 0x80 && r >= 0x20 {
				sb.WriteRune(r)
			} else if r <= 0xFFFF {
				fmt.Fprintf(&sb, "\\u%04x", r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&sb, "\\u%04x\\u%04x", r1, r2)
			}
		}
		return []byte(sb.String()), nil
	})
	reg("unicode-unescape", "Decode \\uXXXX / \\xXX and JSON escapes", unescapeUnicode)
	reg("gzip-compress", "gzip", func(b []byte) ([]byte, error) {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		w.Write(b)
		w.Close()
		return buf.Bytes(), nil
	})
	reg("gzip-decompress", "gunzip (bounded)", func(b []byte) ([]byte, error) {
		r, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		out, err := io.ReadAll(io.LimitReader(r, MaxOutput+1))
		if err != nil {
			return nil, err
		}
		if len(out) > MaxOutput {
			return nil, errors.New("decompressed output exceeds 16 MiB")
		}
		return out, nil
	})
	reg("md5", "MD5 digest (hex)", hashHex(func(b []byte) []byte { h := md5.Sum(b); return h[:] }))
	reg("sha1", "SHA-1 digest (hex)", hashHex(func(b []byte) []byte { h := sha1.Sum(b); return h[:] }))
	reg("sha256", "SHA-256 digest (hex)", hashHex(func(b []byte) []byte { h := sha256.Sum256(b); return h[:] }))
	reg("sha512", "SHA-512 digest (hex)", hashHex(func(b []byte) []byte { h := sha512.Sum512(b); return h[:] }))
	reg("jwt-decode", "Decode a JWT's header and claims as JSON", func(b []byte) ([]byte, error) {
		j, err := ParseJWT(string(b))
		if err != nil {
			return nil, err
		}
		return json.MarshalIndent(map[string]any{"header": j.Header, "claims": j.Claims}, "", "  ")
	})
	reg("json-pretty", "Pretty-print JSON", func(b []byte) ([]byte, error) {
		var buf bytes.Buffer
		err := json.Indent(&buf, b, "", "  ")
		return buf.Bytes(), err
	})
}

// unescapeUnicode decodes \uXXXX (also as surrogate pairs), \xXX and the
// one-letter escapes of JSON and JavaScript. Anything else stays as it is.
func unescapeUnicode(b []byte) ([]byte, error) {
	hexAt := func(i, n int) (rune, bool) {
		if i+n > len(b) {
			return 0, false
		}
		v, err := strconv.ParseUint(string(b[i:i+n]), 16, 32)
		return rune(v), err == nil
	}
	simple := map[byte]byte{'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'f': '\f', 'v': '\v', '\\': '\\', '/': '/', '"': '"', '\'': '\''}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		if b[i] != '\\' || i+1 == len(b) {
			out = append(out, b[i])
			i++
			continue
		}
		if c, ok := simple[b[i+1]]; ok {
			out = append(out, c)
			i += 2
			continue
		}
		if r, ok := hexAt(i+2, 4); ok && b[i+1] == 'u' {
			i += 6
			if utf16.IsSurrogate(r) && i+1 < len(b) && b[i] == '\\' && b[i+1] == 'u' {
				if low, ok := hexAt(i+2, 4); ok && utf16.DecodeRune(r, low) != utf8.RuneError {
					r = utf16.DecodeRune(r, low)
					i += 6
				}
			}
			out = utf8.AppendRune(out, r)
			continue
		}
		if r, ok := hexAt(i+2, 2); ok && b[i+1] == 'x' {
			out = append(out, byte(r))
			i += 4
			continue
		}
		out = append(out, b[i])
		i++
	}
	return out, nil
}

func hashHex(f func([]byte) []byte) func([]byte) ([]byte, error) {
	return func(b []byte) ([]byte, error) { return []byte(hex.EncodeToString(f(b))), nil }
}

func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.NewReplacer("\n", "", "\r", "", " ", "").Replace(s)
	if strings.ContainsAny(s, "-_") {
		return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	}
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
}

func decodeOctal(b []byte) ([]byte, error) {
	var out []byte
	for i := 0; i < len(b); i++ {
		if b[i] == '\\' && i+4 <= len(b) {
			if v, err := strconv.ParseUint(string(b[i+1:i+4]), 8, 8); err == nil {
				out = append(out, byte(v))
				i += 3
				continue
			}
		}
		out = append(out, b[i])
	}
	return out, nil
}

// Names lists the registered transforms in a stable order.
func Names() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Get returns a transform by name.
func Get(name string) (Transform, bool) {
	t, ok := registry[name]
	return t, ok
}

// Step is one stage's result in a chain.
type Step struct {
	Name   string
	Output []byte
	Err    error
}

// Chain applies the named transforms in order, keeping every intermediate
// result; it stops at the first error.
func Chain(input []byte, names ...string) ([]Step, error) {
	var steps []Step
	cur := input
	for _, n := range names {
		t, ok := registry[n]
		if !ok {
			return steps, fmt.Errorf("unknown transform %q", n)
		}
		out, err := t.Fn(cur)
		if err == nil && len(out) > MaxOutput {
			err = errors.New("output exceeds 16 MiB")
		}
		steps = append(steps, Step{Name: n, Output: out, Err: err})
		if err != nil {
			return steps, fmt.Errorf("%s: %w", n, err)
		}
		cur = out
	}
	return steps, nil
}

// HMAC computes a hex HMAC with the given hash (sha1, sha256, sha512).
func HMAC(alg string, key, msg []byte) (string, error) {
	var m interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
	}
	switch alg {
	case "sha1":
		m = hmac.New(sha1.New, key)
	case "sha256":
		m = hmac.New(sha256.New, key)
	case "sha512":
		m = hmac.New(sha512.New, key)
	default:
		return "", fmt.Errorf("unsupported HMAC hash %q", alg)
	}
	m.Write(msg)
	return hex.EncodeToString(m.Sum(nil)), nil
}

// IsPrintable reports whether b is valid UTF-8 without control characters
// other than whitespace.
func IsPrintable(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r < 0x20 && r != '\n' && r != '\r' && r != '\t' {
			return false
		}
	}
	return true
}

// Smart guesses likely decodings of s for the Inspector: URL, Base64,
// JWT. It returns label → decoded text for those that produce printable text
// different from the input.
func Smart(s string) map[string]string {
	out := map[string]string{}
	if j, err := ParseJWT(s); err == nil {
		b, _ := json.Marshal(j.Claims)
		out["jwt claims"] = string(b)
	}
	if strings.Contains(s, "%") || strings.Contains(s, "+") {
		if d, err := url.QueryUnescape(s); err == nil && d != s {
			out["url"] = d
		}
	}
	if len(s) >= 8 {
		if d, err := decodeBase64(s); err == nil && len(d) > 0 && IsPrintable(d) && string(d) != s {
			out["base64"] = string(d)
		}
	}
	if strings.Contains(s, "&") {
		if d := html.UnescapeString(s); d != s {
			out["html"] = d
		}
	}
	return out
}
