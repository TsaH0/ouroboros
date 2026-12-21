package whatweb

import "testing"

// WhatWeb prints one line per redirect step.
func TestEveryLineIsParsedOnItsOwn(t *testing.T) {
	got := parseWhatWebOutput("http://a.test [301 Moved Permanently] HTTPServer[nginx/1.18.0], RedirectLocation[https://a.test/]\n" +
		"https://a.test/ [200 OK] Apache[2.4.41], Country[RESERVED][ZZ], PHP[7.4], Title[a, b]\n")
	want := []string{"a.test HTTPServer nginx/1.18.0", "a.test RedirectLocation https://a.test/", "a.test/ Apache 2.4.41", "a.test/ PHP 7.4"}
	if len(got) != len(want) {
		t.Fatalf("got %d technologies: %+v", len(got), got)
	}
	for i, f := range got {
		if s := f.Value + " " + f.Technology + " " + f.Version; s != want[i] {
			t.Errorf("%d: %q, want %q", i, s, want[i])
		}
	}
}
