package decode

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

func hdr(kv ...string) map[string][]string {
	h := map[string][]string{}
	for i := 0; i < len(kv); i += 2 {
		h[kv[i]] = []string{kv[i+1]}
	}
	return h
}

func mustBody(t *testing.T, h map[string][]string, data []byte) View {
	t.Helper()
	v, ok := Body(h, data)
	if !ok {
		t.Fatalf("not decoded: %q", data)
	}
	return v
}

// ---------------------------------------------------------------- GraphQL --

func TestGraphQLRequestIsFormattedWithItsVariables(t *testing.T) {
	v := mustBody(t, hdr("Content-Type", "application/json"), []byte(
		`{"operationName":"U","query":"query U($id:ID!,$n:Int=3){me:user(id:$id,opt:{a:1}){id name @include(if:true) ...F ...on Admin{level}}} fragment F on User{mail}","variables":{"id":"7"}}`))
	want := `query U($id: ID!, $n: Int = 3) {
  me: user(id: $id, opt: {a: 1}) {
    id
    name @include(if: true)
    ...F
    ... on Admin {
      level
    }
  }
}

fragment F on User {
  mail
}

Variables:
{
  "id": "7"
}`
	if v.Text != want {
		t.Errorf("got:\n%s\nwant:\n%s", v.Text, want)
	}
	if v.Kind != "GraphQL U" {
		t.Errorf("kind %q", v.Kind)
	}
}

func TestGraphQLStringsAndCommentsAreKept(t *testing.T) {
	q := "{ a(s: \"x { y, \\\" }\", b: \"\"\"block \" { \"\"\") # note {\n b }"
	out, ok := FormatGraphQL(q)
	if !ok {
		t.Fatal("not formatted")
	}
	for _, s := range []string{`"x { y, \" }"`, `"""block " { """`, "# note {\n"} {
		if !strings.Contains(out, s) {
			t.Errorf("%q missing from:\n%s", s, out)
		}
	}
}

func TestGraphQLBatchAndPersistedQuery(t *testing.T) {
	v := mustBody(t, hdr("Content-Type", "application/json"), []byte(`[{"query":"{a}"},{"query":"{b}"}]`))
	if !strings.Contains(v.Text, "  a\n") || !strings.Contains(v.Text, "  b\n") || v.Kind != "GraphQL batch of 2" {
		t.Errorf("batch: %q %s", v.Kind, v.Text)
	}
	v = mustBody(t, hdr("Content-Type", "application/json"), []byte(`{"operationName":"Q","extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`))
	if !strings.Contains(v.Text, "abc") {
		t.Errorf("persisted query hash not shown: %s", v.Text)
	}
}

func TestOrdinaryJSONIsNotGraphQL(t *testing.T) {
	for _, s := range []string{`{"query":"red shoes"}`, `{"query":{"match":1}}`, `{"a":1}`, `[]`, `[{"query":"{a}"},{"x":1}]`, `{"query":"{a"}`, `{`} {
		if v, ok := Body(hdr("Content-Type", "application/json"), []byte(s)); ok {
			t.Errorf("%s taken for %s", s, v.Kind)
		}
	}
}

func TestGraphQLInURL(t *testing.T) {
	out, ok := GraphQLURL("https://a.test/graphql?query=%7Bme%7Bid%7D%7D&variables=%7B%22a%22%3A1%7D")
	if !ok || !strings.Contains(out.Text, "me {\n    id") || !strings.Contains(out.Text, `"a": 1`) {
		t.Errorf("%v %s", ok, out.Text)
	}
	if _, ok := GraphQLURL("https://a.test/search?query=shoes"); ok {
		t.Error("a search is not GraphQL")
	}
}

// Formatting may only change whitespace and optional commas.
func FuzzFormatGraphQLKeepsTokens(f *testing.F) {
	f.Add(`query A($a:[Int!]=[1,2]){x(a:$a){y}}`)
	f.Add("{a #c\n b}")
	f.Add(`{a(s:"""q""" t:"\"") ...on B @d{c}}`)
	f.Fuzz(func(t *testing.T, q string) {
		out, ok := FormatGraphQL(q)
		if !ok {
			return
		}
		noComma := func(ts []string) []string {
			return slices.DeleteFunc(ts, func(s string) bool { return s == "," })
		}
		a, _ := graphqlTokens(q)
		b, ok := graphqlTokens(out)
		if !ok || !slices.Equal(noComma(a), noComma(b)) {
			t.Fatalf("tokens changed:\n%q\n%q", a, b)
		}
	})
}

// -------------------------------------------------------------------- SSE --

func TestServerSentEventsAreSplit(t *testing.T) {
	v := mustBody(t, hdr("Content-Type", "text/event-stream; charset=utf-8"),
		[]byte("\ufeff: hello\r\nevent: tick\r\nid: 4\r\ndata: {\"a\":1}\r\n\r\ndata: one\ndata:two\nretry: 10\n\ndata: cut"))
	want := `#1 event: tick · id: 4
{
  "a": 1
}

#2 message · retry: 10
one
two

#3 message (not finished)
cut`
	if v.Text != want {
		t.Errorf("got:\n%s\nwant:\n%s", v.Text, want)
	}
	if v.Kind != "3 server-sent events" {
		t.Errorf("kind %q", v.Kind)
	}
}

// --------------------------------------------------------------- Protobuf --

func tag(num, wire int) []byte { return binary.AppendUvarint(nil, uint64(num<<3|wire)) }

func lenField(num int, b []byte) []byte {
	return append(binary.AppendUvarint(tag(num, 2), uint64(len(b))), b...)
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func TestProtobufWithoutASchema(t *testing.T) {
	uuid := "0f8fad5b-d9cb-469f-a165-70867728950e" // its length is a printable byte
	msg := join(
		tag(1, 0), []byte{0x96, 0x01},
		lenField(2, []byte("héllo\n")),
		lenField(3, join(tag(1, 0), []byte{1}, lenField(2, []byte("in")))),
		lenField(4, []byte{0xff, 0xfe}),
		tag(5, 5), []byte{0, 0, 0x80, 0x3f},
		tag(6, 1), binary.LittleEndian.AppendUint64(nil, 7),
		lenField(7, nil),
		lenField(8, lenField(1, []byte(uuid))),
		tag(9, 3), tag(1, 0), []byte{2}, tag(9, 4),
		tag(10, 0), binary.AppendUvarint(nil, ^uint64(0)),
	)
	v := mustBody(t, hdr("Content-Type", "application/x-protobuf"), msg)
	want := `1: 150
2: "héllo\n"
3 {
  1: 1
  2: "in"
}
4: 2 bytes ff fe
5: 0x3f800000 (float 1)
6: 0x0000000000000007 (int 7)
7: ""
8 {
  1: "` + uuid + `"
}
9 {
  1: 2
}
10: 18446744073709551615 (int -1)`
	if v.Text != want {
		t.Errorf("got:\n%s\nwant:\n%s", v.Text, want)
	}
}

func TestProtobufShowsWhatItCouldRead(t *testing.T) {
	v := mustBody(t, hdr("Content-Type", "application/protobuf"), append(lenField(1, []byte("ok")), 0x12, 0x09, 'x'))
	if !strings.Contains(v.Text, `1: "ok"`) || !strings.Contains(v.Text, "3 bytes") {
		t.Errorf("got %s", v.Text)
	}
	if _, ok := Protobuf([]byte{0xff}); ok {
		t.Error("garbage was decoded")
	}
}

// Nested messages and groups must neither exhaust the stack nor take long.
func TestProtobufNestingIsBounded(t *testing.T) {
	deep := []byte{0x08, 1}
	for range 5000 {
		deep = lenField(1, deep)
	}
	Protobuf(deep)
	Protobuf(bytes.Repeat([]byte{0x0b}, 1<<20))
}

func FuzzProtobuf(f *testing.F) {
	f.Add([]byte{0x0a, 0x02, 0x08, 0x01, 0x0b, 0x0c})
	f.Fuzz(func(t *testing.T, b []byte) { Protobuf(b); Body(hdr("Content-Type", "application/grpc"), b) })
}

// ------------------------------------------------------------------- gRPC --

func grpcFrame(flag byte, b []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{flag}, uint32(len(b))), b...)
}

func TestGRPCMessagesAreSplitAndDecompressed(t *testing.T) {
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write(lenField(1, []byte("zipped")))
	zw.Close()
	data := join(grpcFrame(0, lenField(1, []byte("plain"))), grpcFrame(1, z.Bytes()), grpcFrame(0, nil), []byte{0, 0, 0, 0, 9, 1})
	v := mustBody(t, hdr("content-type", "application/grpc+proto", "grpc-encoding", "gzip"), data)
	for _, s := range []string{"message 1 · 7 bytes\n1: \"plain\"", "message 2 · ", "1: \"zipped\"", "message 3 · 0 bytes\n(empty)", "message 4 · 9 bytes, only 1 captured"} {
		if !strings.Contains(v.Text, s) {
			t.Errorf("%q missing from:\n%s", s, v.Text)
		}
	}
	if v.Kind != "gRPC" {
		t.Errorf("kind %q", v.Kind)
	}
}

func TestGRPCWebTextWithTrailers(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString // each part is padded on its own
	data := enc(grpcFrame(0, lenField(1, []byte("hi")))) + enc(grpcFrame(0x80, []byte("grpc-status:0\r\n")))
	v := mustBody(t, hdr("Content-Type", "application/grpc-web-text"), []byte(data))
	if !strings.Contains(v.Text, `1: "hi"`) || !strings.Contains(v.Text, "trailers\ngrpc-status:0") {
		t.Errorf("got %s", v.Text)
	}
}

func TestOtherBodiesAreLeftAlone(t *testing.T) {
	for ct, body := range map[string]string{"text/html": "<p>", "application/grpc": "not grpc", "text/event-stream": "", "": "x"} {
		if v, ok := Body(hdr("Content-Type", ct), []byte(body)); ok {
			t.Errorf("%s %q decoded as %s", ct, body, v.Kind)
		}
	}
}
