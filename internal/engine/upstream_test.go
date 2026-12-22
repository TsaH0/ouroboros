package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/session"
	"github.com/TsaH0/ouroboros/internal/store"
)

func TestUpstreamTLSSettingsReachEveryToolAndAreNotSaved(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "token="+r.Header.Get("X-Token")+";")
	}))
	defer srv.Close()
	st := store.NewMemoryStore()
	e, err := New(context.Background(), st, Config{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	send := func(h2 bool) (*repeater.Result, error) {
		return e.Repeater.Send(context.Background(), nil, repeater.Edits{Method: "GET", URL: srv.URL}, h2, true)
	}
	if _, err := send(false); err == nil {
		t.Fatal("the Repeater accepted an untrusted certificate")
	}
	o := e.Proxy.Options()
	o.InsecureUpstream, o.EnableHTTP2 = true, !o.EnableHTTP2
	if err := e.SetProxyOptions(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	for _, h2 := range []bool{false, true} {
		if _, err := send(h2); err != nil {
			t.Errorf("Repeater (h2 %v): %v", h2, err)
		}
	}
	// A session macro reads its value from the same kind of server.
	if err := e.Sessions.Set([]session.Rule{{Name: "m", Enabled: true, MacroMethod: "GET", MacroURL: srv.URL,
		Extract: "(token)=", Target: "header:X-Token"}}); err != nil {
		t.Fatal(err)
	}
	if res, err := send(false); err != nil || !strings.Contains(string(res.Response.Body), "token=token;") {
		t.Errorf("session macro: %v, %+v", err, res)
	}
	if s, _ := st.GetSetting(context.Background(), KeyProxyOptions); s == "" || strings.Contains(strings.ToLower(s), "insecure") {
		t.Errorf("saved options: %s", s)
	}
}

func TestResentWebSocketFramesAreStoredAndAnnounced(t *testing.T) {
	st := store.NewMemoryStore()
	e, err := New(context.Background(), st, Config{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	sub := e.Bus.Subscribe(4, func(ev any) bool { _, ok := ev.(msg.WSFrame); return ok })
	e.RecordFrame(&model.WSMessage{ID: "F", ConnID: "C", Opcode: 1, Payload: []byte("x")})
	if got, _ := st.ListWSMessages(context.Background(), "C", 0); len(got) != 1 {
		t.Errorf("%d frames stored", len(got))
	}
	if ev := <-sub.C; ev.(msg.WSFrame).Msg.ID != "F" {
		t.Errorf("announced %+v", ev)
	}
}
