package codec

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestRoundTrips(t *testing.T) {
	in := []byte("a b&c=d/é<x>\"'")
	pairs := [][2]string{
		{"url-encode", "url-decode"}, {"url-encode-all", "url-decode"}, {"html-encode", "html-decode"},
		{"base64-encode", "base64-decode"}, {"base64url-encode", "base64-decode"}, {"hex-encode", "hex-decode"},
		{"octal-encode", "octal-decode"}, {"gzip-compress", "gzip-decompress"}, {"unicode-escape", "unicode-unescape"},
	}
	for _, p := range pairs {
		steps, err := Chain(in, p[0], p[1])
		if err != nil {
			t.Fatalf("%v: %v", p, err)
		}
		if got := string(steps[1].Output); got != string(in) {
			t.Errorf("%v: %q", p, got)
		}
	}
}

func TestHashesAndChainErrors(t *testing.T) {
	steps, err := Chain([]byte("abc"), "sha256")
	if err != nil || string(steps[0].Output) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha256: %s %v", steps[0].Output, err)
	}
	if _, err := Chain([]byte("!!"), "base64-decode"); err == nil {
		t.Fatal("bad base64 should error")
	}
	if _, err := Chain(nil, "rot13"); err == nil {
		t.Fatal("unknown transform should error")
	}
}

func makeJWT(secret string) string {
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(`{"sub":"42","admin":false}`))
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(signed))
	return signed + "." + enc.EncodeToString(m.Sum(nil))
}

func TestJWTParseAndVerify(t *testing.T) {
	tok := makeJWT("s3cret")
	j, err := ParseJWT("Bearer " + tok)
	if err != nil {
		t.Fatal(err)
	}
	if j.Alg() != "HS256" || j.Claims["sub"] != "42" {
		t.Fatalf("%+v", j)
	}
	if ok, _ := j.VerifyHMAC([]byte("s3cret")); !ok {
		t.Fatal("valid signature rejected")
	}
	if ok, _ := j.VerifyHMAC([]byte("wrong")); ok {
		t.Fatal("wrong secret accepted")
	}
	steps, err := Chain([]byte(tok), "jwt-decode")
	if err != nil || !strings.Contains(string(steps[0].Output), `"admin": false`) {
		t.Fatalf("%s %v", steps[0].Output, err)
	}
}

func TestGzipBombIsBounded(t *testing.T) {
	big := make([]byte, MaxOutput+10)
	steps, _ := Chain(big, "gzip-compress")
	if _, err := Chain(steps[0].Output, "gzip-decompress"); err == nil {
		t.Fatal("expected size error")
	}
}

func TestSmart(t *testing.T) {
	got := Smart(makeJWT("x"))
	if !strings.Contains(got["jwt claims"], `"sub":"42"`) {
		t.Fatalf("%v", got)
	}
	if Smart("aGVsbG8gd29ybGQ=")["base64"] != "hello world" {
		t.Fatal("base64 guess")
	}
	if Smart("a%20b")["url"] != "a b" {
		t.Fatal("url guess")
	}
}

func TestUnicodeEscapesRoundTrip(t *testing.T) {
	for _, s := range []string{"é 😀", "line\nbreak\ttab", `say "hi"`, `C:\temp`, "日本"} {
		steps, err := Chain([]byte(s), "unicode-escape", "unicode-unescape")
		if err != nil || string(steps[1].Output) != s {
			t.Errorf("%q → %v, %v", s, steps, err)
		}
	}
	for in, want := range map[string]string{
		`\ud83d\ude00`: "😀", `\u003cb\u003e`: "<b>", `\x41\/\"`: `A/"`, `\ud83d!`: "\uFFFD!", `100\% \u12`: `100\% \u12`, "a\nb": "a\nb",
	} {
		steps, err := Chain([]byte(in), "unicode-unescape")
		if err != nil || string(steps[0].Output) != want {
			t.Errorf("unescape %q = %v, %v; want %q", in, steps, err, want)
		}
	}
}
