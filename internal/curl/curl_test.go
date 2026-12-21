package curl

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

func TestCommand(t *testing.T) {
	h := func(kv ...string) map[string][]string {
		m := map[string][]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = append(m[kv[i]], kv[i+1])
		}
		return m
	}
	for name, c := range map[string]struct {
		req  Request
		want string
	}{
		"head":       {Request{Method: "HEAD", URL: "https://a.test/"}, `curl -sS -i --head 'https://a.test/'`},
		"traversal":  {Request{Method: "GET", URL: "https://a.test/x/../../etc?a=/./b"}, `curl -sS -i -X 'GET' 'https://a.test/x/../../etc?a=/./b' --path-as-is`},
		"brackets":   {Request{Method: "GET", URL: "https://a.test/?f[a]=1"}, `curl -sS -i -X 'GET' 'https://a.test/?f[a]=1' --globoff`},
		"same host":  {Request{Method: "GET", URL: "https://a.test/", Headers: h("Host", "A.test")}, `curl -sS -i -X 'GET' 'https://a.test/'`},
		"other host": {Request{Method: "GET", URL: "https://a.test/", Headers: h("Host", "b.test")}, `curl -sS -i -X 'GET' 'https://a.test/' -H 'Host: b.test'`},
		"proxy only": {Request{Method: "GET", URL: "https://a.test/", Headers: h("Proxy-Authorization", "Basic x", "Connection", "close")}, `curl -sS -i -X 'GET' 'https://a.test/'`},
		"empty":      {Request{Method: "GET", URL: "https://a.test/", Headers: h("X-A", "")}, `curl -sS -i -X 'GET' 'https://a.test/' -H 'X-A;'`},
		"encoded":    {Request{Method: "GET", URL: "https://a.test/", Headers: h("Accept-Encoding", "gzip")}, `curl -sS -i -X 'GET' 'https://a.test/' -H 'Accept-Encoding: gzip' --compressed`},
		"quote":      {Request{Method: "POST", URL: "https://a.test/", Headers: h("Content-Type", "text/plain"), Body: []byte("it's")}, `curl -sS -i -X 'POST' 'https://a.test/' -H 'Content-Type: text/plain' --data-raw 'it'\''s'`},
		"no type":    {Request{Method: "POST", URL: "https://a.test/", Body: []byte("a")}, `curl -sS -i -X 'POST' 'https://a.test/' -H 'Content-Type:' --data-raw 'a'`},
	} {
		if got, omitted := Command(c.req, nil); got != c.want || omitted {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
	}
	for _, body := range []string{"\xff\xfe", "a\x00b"} {
		if got, omitted := Command(Request{Method: "POST", URL: "https://a.test/", Body: []byte(body)}, nil); !omitted || strings.Contains(got, "data") {
			t.Errorf("binary body %q: %s omitted=%v", body, got, omitted)
		}
	}
}

// Runs the generated command with a real shell and curl.
func TestCommandSendsTheSameRequest(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	var got *http.Request
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, body = r, string(b)
	}))
	defer srv.Close()
	want := Request{Method: "PUT", URL: srv.URL + "/a/../b[1]/{x}?q=$(id)&f[a]=`id`", Body: []byte("it's \"$HOME\"\n%41"),
		Headers: map[string][]string{"X-Quote": {`a'b"c$d`}, "X-Empty": {""}, "Host": {"other.test"}}}
	cmd, _ := Command(want, nil)
	if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", cmd, err, out)
	}
	_, hasEmpty := got.Header["X-Empty"]
	_, hasType := got.Header["Content-Type"]
	if got.Method != "PUT" || srv.URL+got.RequestURI != want.URL || got.Host != "other.test" || body != string(want.Body) ||
		got.Header.Get("X-Quote") != want.Headers["X-Quote"][0] || !hasEmpty || hasType {
		t.Fatalf("%s\nsent %s %s host=%s headers=%v body=%q", cmd, got.Method, got.RequestURI, got.Host, got.Header, body)
	}
}

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		"plain":       "'plain'",
		"it's":        `'it'\''s'`,
		"$(rm -rf ~)": "'$(rm -rf ~)'",
		"":            "''",
	} {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}
