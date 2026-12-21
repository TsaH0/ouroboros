package repeater

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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
