package repeater

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/session"
)

func TestSendRecordsFlowWithTimingAndParent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "token="+r.Header.Get("X-CSRF"))
	}))
	defer srv.Close()
	macro := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `csrf:"abc"`) }))
	defer macro.Close()

	s := NewHTTPService(nil)
	var got []*model.Flow
	s.SetRecorder(func(f *model.Flow) { got = append(got, f) })
	h := session.New(nil)
	if err := h.Set([]session.Rule{{Name: "c", Enabled: true, MacroURL: macro.URL, Extract: `csrf:"(\w+)"`, Target: "header:X-CSRF"}}); err != nil {
		t.Fatal(err)
	}
	s.SetSessionHandler(h)
	parent := &model.Flow{ID: "P1", Request: &model.Message{Method: "GET", URL: srv.URL + "/x"}}
	res, err := s.Send(context.Background(), parent, Edits{}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Response.Body) != "token=abc" {
		t.Fatalf("session handling not applied: %q", res.Response.Body)
	}
	if res.Timing.Total <= 0 || len(got) != 1 || got[0].ParentFlowID != "P1" || got[0].Source != model.SourceRepeater {
		t.Fatalf("timing %v flows %+v", res.Timing, got)
	}
}

func TestSendHTTP2Toggle(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Proto) }))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	s := NewHTTPService(nil)
	s.h2.Transport = srv.Client().Transport
	res, err := s.Send(context.Background(), nil, Edits{Method: "GET", URL: srv.URL}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Response.Body) != "HTTP/2.0" || res.Flow.Protocol != model.ProtoHTTP2 {
		t.Fatalf("%q %s", res.Response.Body, res.Flow.Protocol)
	}
}

// SendRaw must put the bytes on the wire untouched: odd casing, header
// order, duplicate headers and a non-standard line all survive.
func TestSendRawPreservesExactBytes(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	received := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		var head strings.Builder
		for {
			line, err := br.ReadString('\n')
			head.WriteString(line)
			if err != nil || line == "\r\n" {
				break
			}
		}
		received <- head.String()
		io.WriteString(c, "HTTP/1.1 200 OK\r\nX-Order: b\r\nContent-Length: 2\r\n\r\nhi")
	}()
	raw := "GET /p?q=1 HTTP/1.1\r\nhOsT: weird\r\nZ-Header:  spaced \r\nA: 1\r\nA: 2\r\nnot-a-header-line\r\n\r\n"
	s := NewHTTPService(nil)
	var rec *model.Flow
	s.SetRecorder(func(f *model.Flow) { rec = f })
	res, err := s.SendRaw(context.Background(), RawTarget{Host: l.Addr().String()}, []byte(raw), "P", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-received; got != raw {
		t.Fatalf("wire bytes changed:\n%q\n%q", got, raw)
	}
	if string(res.Response.Body) != "hi" || !strings.Contains(string(res.Response.Raw), "X-Order: b") {
		t.Fatalf("response %+v", res.Response)
	}
	if rec == nil || string(rec.Request.Raw) != raw || rec.ParentFlowID != "P" {
		t.Fatal("raw flow not recorded")
	}
}

func TestSendRawScopeAndTargets(t *testing.T) {
	if _, err := TargetFromURL("https://a.com/x"); err != nil {
		t.Fatal(err)
	}
	tg, _ := TargetFromURL("https://a.com/x")
	if tg.Host != "a.com:443" || !tg.TLS {
		t.Fatalf("%+v", tg)
	}
	tg, _ = TargetFromURL("http://a.com:8080/")
	if tg.Host != "a.com:8080" || tg.TLS {
		t.Fatalf("%+v", tg)
	}
	s := NewHTTPService(denyAll{})
	if _, err := s.SendRaw(context.Background(), RawTarget{Host: "a.com:80"}, []byte("GET / HTTP/1.1\r\n\r\n"), "", false); err != ErrOutOfScope {
		t.Fatalf("err %v", err)
	}
}

type denyAll struct{}

func (denyAll) Evaluate(*url.URL) bool            { return false }
func (denyAll) Status(*url.URL) model.ScopeStatus { return model.ScopeOutOfScope }
