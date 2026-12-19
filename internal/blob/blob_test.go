package blob

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	cases := [][]byte{nil, {}, []byte("tiny"), bytes.Repeat([]byte("compress me "), 1000)}
	for _, in := range cases {
		codec, enc := Encode(in)
		out, err := Decode(codec, enc)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(in, out) || (in == nil) != (out == nil) {
			t.Fatalf("round trip %q -> %q", in, out)
		}
	}
}

func TestLargeRepetitiveBodyIsCompressed(t *testing.T) {
	in := bytes.Repeat([]byte("{\"k\":\"v\"},"), 10000)
	codec, enc := Encode(in)
	if codec != CodecZstd || len(enc) > len(in)/10 {
		t.Fatalf("codec %s, %d -> %d bytes", codec, len(in), len(enc))
	}
}

func TestUnknownCodecIsAnError(t *testing.T) {
	if _, err := Decode("brotli", []byte("x")); err == nil {
		t.Fatal("expected error")
	}
}
