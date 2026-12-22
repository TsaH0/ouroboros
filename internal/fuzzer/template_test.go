package fuzzer

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TsaH0/ouroboros/internal/repeater"
)

func parse(t *testing.T, e repeater.Edits) *Template {
	t.Helper()
	tpl, err := ParseTemplate(e)
	if err != nil {
		t.Fatal(err)
	}
	return tpl
}

func TestTemplateRendersEveryField(t *testing.T) {
	form := map[string][]string{"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"}}
	const p = "a b&c/é"
	for name, c := range map[string]struct {
		in  repeater.Edits
		raw bool
		get func(repeater.Edits) string
		out string
	}{
		"query":    {repeater.Edits{URL: "https://h/x?id=§1§&k=v"}, false, func(e repeater.Edits) string { return e.URL }, "https://h/x?id=a%20b%26c%2F%C3%A9&k=v"},
		"form":     {repeater.Edits{Headers: form, Body: []byte("u=§x§&p=1")}, false, func(e repeater.Edits) string { return string(e.Body) }, "u=a%20b%26c%2F%C3%A9&p=1"},
		"form raw": {repeater.Edits{Headers: form, Body: []byte("u=§x§&p=1")}, true, func(e repeater.Edits) string { return string(e.Body) }, "u=" + p + "&p=1"},
		"body":     {repeater.Edits{Body: []byte(`{"u":"§x§"}`)}, false, func(e repeater.Edits) string { return string(e.Body) }, `{"u":"` + p + `"}`},
		"header":   {repeater.Edits{Headers: map[string][]string{"X": {"one", "v=§2§;"}}}, false, func(e repeater.Edits) string { return strings.Join(e.Headers["X"], "|") }, "one|v=" + p + ";"},
	} {
		tpl := parse(t, c.in)
		got, err := tpl.Render(p, c.raw)
		if err != nil || c.get(got) != c.out {
			t.Errorf("%s: %q, %v; want %q", name, c.get(got), err, c.out)
		}
		if b := c.get(tpl.Baseline()); strings.Contains(b, Marker) || b != strings.ReplaceAll(c.get(c.in), Marker, "") {
			t.Errorf("%s: baseline %q", name, b)
		}
	}
}

// One attack renders from many goroutines, so a render must not write to
// anything the next one reads.
func TestRenderDoesNotShareHeaders(t *testing.T) {
	tpl := parse(t, repeater.Edits{Headers: map[string][]string{"X": {"§a§"}}})
	one, _ := tpl.Render("1", false)
	two, _ := tpl.Render("2", false)
	if one.Headers["X"][0] != "1" || two.Headers["X"][0] != "2" || tpl.Baseline().Headers["X"][0] != "a" {
		t.Fatal(one.Headers, two.Headers)
	}
}

func TestTemplateRefusesUnclearMarks(t *testing.T) {
	for name, e := range map[string]repeater.Edits{
		"none":        {URL: "https://h/"},
		"one":         {URL: "https://h/§1"},
		"two fields":  {URL: "https://h/§1", Body: []byte("2§")},
		"two places":  {URL: "https://h/§1§/§2§"},
		"header name": {Headers: map[string][]string{"§X§": {"1"}}},
	} {
		if _, err := ParseTemplate(e); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	tpl := parse(t, repeater.Edits{URL: "https://h/?q=§1§"})
	for _, p := range []string{"a b", "a#b", "a\r\nX: y"} {
		if _, err := tpl.Render(p, true); err == nil {
			t.Errorf("raw %q in a URL accepted", p)
		}
	}
}

func TestSuggestFindsValues(t *testing.T) {
	e := repeater.Edits{Method: "POST", URL: "https://h1.test/users/42/edit?tab=x&§old§=&flag#frag=1",
		Headers: map[string][]string{"Cookie": {"sid=abc; role=user"}, "Content-Type": {"application/json"}},
		Body:    []byte(`{"id": 7, "a":{"k":"v\"w","n":null}, "l":[true, "s"], "z":""}`)}
	var got []string
	for _, s := range Suggest(e) {
		tpl := parse(t, s)
		got = append(got, tpl.Original)
		if strings.Contains(tpl.Baseline().URL+string(tpl.Baseline().Body), Marker) {
			t.Fatal("markers left")
		}
	}
	want := []string{"x", "", "42", "abc", "user", "7", `v\"w`, "true", "s", ""}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func FuzzSuggest(f *testing.F) {
	f.Add("https://h/a1/?x=1&y", `{"a":[1,{"b":"c"}]}`)
	f.Add("//?#", `{"a":}`)
	f.Add("a://1", "[[]]")
	f.Fuzz(func(t *testing.T, u, body string) {
		if strings.Contains(u+body, Marker) {
			t.Skip()
		}
		e := repeater.Edits{URL: u, Body: []byte(body), Headers: map[string][]string{"Content-Type": {"application/json"}}}
		for _, s := range Suggest(e) {
			tpl, err := ParseTemplate(s)
			if err != nil {
				t.Fatal(err)
			}
			if b := tpl.Baseline(); b.URL != u || string(b.Body) != body {
				t.Fatalf("the baseline changed: %q %q", b.URL, b.Body)
			}
		}
	})
}

func TestParsePayloads(t *testing.T) {
	file := filepath.Join(t.TempDir(), "words list.txt")
	if err := os.WriteFile(file, []byte("one\r\n\ntwo\n@range 1-9"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, more, err := ParsePayloads("a b \n\n@empty\n@range 08-11\n@range 0-25/10\n@file "+file+"\nfile:///etc/passwd", 100)
	want := []string{"a b ", "", "08", "09", "10", "11", "0", "10", "20", "one", "two", "@range 1-9", "file:///etc/passwd"}
	if err != nil || more || !slices.Equal(got, want) {
		t.Fatalf("%q, %v, %v", got, more, err)
	}
	got, more, err = ParsePayloads("@range 0-9223372036854775807", 3)
	if err != nil || !more || len(got) != 3 {
		t.Fatalf("%q, %v, %v", got, more, err)
	}
	if got, _, _ := ParsePayloads("@range 9223372036854775806-9223372036854775807", 9); len(got) != 2 {
		t.Fatalf("the end of the range overflowed: %q", got)
	}
	for _, bad := range []string{"", "\n", "@range 5-1", "@range 1-5/0", "@range x", "@range 1", "@file /does/not/exist", "@file /dev/zero", "@file " + t.TempDir()} {
		if _, _, err := ParsePayloads(bad, 10); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
