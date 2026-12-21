package httpenc

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
)

func compress(t testing.TB, coding, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser
	switch coding {
	case "gzip":
		w = gzip.NewWriter(&b)
	case "deflate":
		w = zlib.NewWriter(&b)
	case "raw-deflate":
		w, _ = flate.NewWriter(&b, flate.DefaultCompression)
	case "zstd":
		w, _ = zstd.NewWriter(&b)
	}
	io.WriteString(w, s)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func enc(v ...string) map[string][]string { return map[string][]string{"content-encoding": v} }

func TestDecode(t *testing.T) {
	const text = "the quick brown fox"
	twice := compress(t, "zstd", string(compress(t, "gzip", text)))
	for name, c := range map[string]struct {
		h    map[string][]string
		body []byte
	}{
		"gzip":          {enc("gzip"), compress(t, "gzip", text)},
		"x-gzip":        {enc("X-GZIP"), compress(t, "gzip", text)},
		"zlib":          {enc("deflate"), compress(t, "deflate", text)},
		"raw deflate":   {enc("deflate"), compress(t, "raw-deflate", text)},
		"zstd":          {enc("zstd"), compress(t, "zstd", text)},
		"stacked":       {enc("gzip, zstd"), twice},
		"stacked lines": {enc("gzip", "zstd"), twice},
	} {
		out, complete, err := Decode(c.h, c.body, 1<<20)
		if string(out) != text || !complete || err != nil {
			t.Errorf("%s: %q complete=%v err=%v", name, out, complete, err)
		}
	}
}

func TestDecodeLimitsAndDamage(t *testing.T) {
	big := compress(t, "gzip", strings.Repeat("a", 8<<20))
	if out, complete, err := Decode(enc("gzip"), big, 1000); len(out) != 1000 || complete || err != nil {
		t.Fatalf("limit: %d bytes complete=%v err=%v", len(out), complete, err)
	}
	var text strings.Builder
	for i := range 20000 {
		text.WriteString(strings.Repeat(string(rune('a'+i%26)), i%7))
	}
	cut := compress(t, "gzip", text.String())
	cut = cut[:len(cut)-20]
	out, complete, err := Decode(enc("gzip"), cut, 1<<20)
	if complete || err != nil || len(out) == 0 || !strings.HasPrefix(text.String(), string(out)) {
		t.Fatalf("truncated input: %d bytes complete=%v err=%v", len(out), complete, err)
	}
	if _, _, err := Decode(nil, []byte("x"), 10); !errors.Is(err, ErrNotEncoded) {
		t.Fatalf("plain: %v", err)
	}
	for _, h := range []map[string][]string{enc("br"), enc("gzip"), enc("gzip,gzip,gzip,gzip,gzip"), nil} {
		if got := Text(h, []byte("plain"), 10); string(got) != "plain" {
			t.Fatalf("Text(%v) = %q", h, got)
		}
	}
}

func TestFilterAccept(t *testing.T) {
	for in, want := range map[string]string{
		"gzip, deflate, br, zstd": "gzip, deflate, zstd",
		"br, gzip;q=0.5":          "gzip;q=0.5",
		"BR;q=1":                  "identity",
		"":                        "",
		"gzip,, '\"><x>":          "gzip,, '\"><x>",
	} {
		if got := FilterAccept(in); got != want {
			t.Errorf("FilterAccept(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTrimPartialRune(t *testing.T) {
	const s = "aжё😀"
	for i := range len(s) + 1 {
		got := string(TrimPartialRune([]byte(s[:i])))
		if !utf8.ValidString(got) || !strings.HasPrefix(s, got) || i-len(got) > 3 {
			t.Errorf("cut at %d: %q", i, got)
		}
	}
}

func FuzzDecode(f *testing.F) {
	for _, c := range []string{"gzip", "deflate", "zstd"} {
		f.Add(c, compress(f, c, "hello hello hello"))
	}
	f.Add("gzip, zstd", []byte{0x1f, 0x8b})
	f.Fuzz(func(t *testing.T, coding string, body []byte) {
		if out, _, _ := Decode(enc(coding), body, 4096); len(out) > 4096 {
			t.Fatalf("%d bytes exceed the limit", len(out))
		}
	})
}
