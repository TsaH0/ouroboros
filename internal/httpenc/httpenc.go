// Package httpenc undoes the Content-Encoding of HTTP message bodies, so that
// scanners, search, rewrite rules and viewers see the text a browser would.
// Input comes from the network: output is always bounded and errors never
// discard what could be decoded.
package httpenc

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
)

// ErrNotEncoded is returned by Decode for a body without a content coding.
var ErrNotEncoded = errors.New("body has no content encoding")

// maxLayers bounds stacked codings such as "gzip, gzip".
const maxLayers = 4

// codings returns the content codings of a message in the order they were
// applied, without "identity".
func codings(headers map[string][]string) []string {
	var out []string
	for k, vs := range headers {
		if !strings.EqualFold(k, "Content-Encoding") {
			continue
		}
		for _, v := range vs {
			for _, c := range strings.Split(v, ",") {
				if c = strings.ToLower(strings.TrimSpace(c)); c != "" && c != "identity" {
					out = append(out, c)
				}
			}
		}
	}
	return out
}

// Decode returns the decoded form of body, at most limit bytes. complete is
// false when the output was cut at limit or the input ended early or was
// damaged; out then holds what came before. err is set when nothing could be
// decoded, and is ErrNotEncoded when there is nothing to decode.
func Decode(headers map[string][]string, body []byte, limit int) (out []byte, complete bool, err error) {
	cs := codings(headers)
	if len(cs) == 0 || len(body) == 0 {
		return nil, false, ErrNotEncoded
	}
	if len(cs) > maxLayers {
		return nil, false, fmt.Errorf("%d stacked content encodings", len(cs))
	}
	var r io.Reader = bytes.NewReader(body)
	for i := len(cs) - 1; i >= 0; i-- {
		layer, closeLayer, err := open(cs[i], r)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", cs[i], err)
		}
		defer closeLayer()
		r = layer
	}
	out, err = io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if len(out) > limit {
		return out[:limit], false, nil
	}
	if err != nil {
		if len(out) == 0 {
			return nil, false, err
		}
		return out, false, nil
	}
	return out, true, nil
}

// Text returns the decoded body, or body itself when it is not encoded or
// cannot be decoded.
func Text(headers map[string][]string, body []byte, limit int) []byte {
	if out, _, err := Decode(headers, body, limit); err == nil {
		return out
	}
	return body
}

// TrimPartialRune drops the bytes of a UTF-8 character that a cut split, so
// clipped text is not mistaken for binary data.
func TrimPartialRune(b []byte) []byte {
	for i := 1; i < utf8.UTFMax && i <= len(b); i++ {
		if utf8.RuneStart(b[len(b)-i]) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i]
			}
			break
		}
	}
	return b
}

func open(coding string, r io.Reader) (io.Reader, func(), error) {
	switch coding {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, nil, err
		}
		return zr, func() { _ = zr.Close() }, nil
	case "deflate":
		// The standard means zlib, but some servers send raw deflate.
		br := bufio.NewReader(r)
		head, _ := br.Peek(2)
		if len(head) == 2 && head[0]&0x0f == 8 && (int(head[0])<<8|int(head[1]))%31 == 0 {
			zr, err := zlib.NewReader(br)
			if err != nil {
				return nil, nil, err
			}
			return zr, func() { _ = zr.Close() }, nil
		}
		fr := flate.NewReader(br)
		return fr, func() { _ = fr.Close() }, nil
	case "zstd":
		// RFC 9659 limits the window for HTTP to 8 MiB.
		zr, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(8<<20))
		if err != nil {
			return nil, nil, err
		}
		return zr, zr.Close, nil
	}
	return nil, nil, errors.New("unsupported content encoding")
}

// unsupported lists the registered codings that Decode cannot undo.
var unsupported = map[string]bool{"br": true, "dcb": true, "dcz": true, "compress": true, "x-compress": true}

// FilterAccept removes the codings Decode cannot undo from an Accept-Encoding
// value. Everything else, including malformed values, is kept as written.
func FilterAccept(value string) string {
	parts := strings.Split(value, ",")
	kept := parts[:0:0]
	for _, p := range parts {
		name, _, _ := strings.Cut(p, ";")
		if !unsupported[strings.ToLower(strings.TrimSpace(name))] {
			kept = append(kept, p)
		}
	}
	switch len(kept) {
	case len(parts):
		return value
	case 0:
		return "identity"
	}
	return strings.TrimSpace(strings.Join(kept, ","))
}
