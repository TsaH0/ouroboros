package decode

import (
	"bytes"
	"testing"
)

// The viewers decode on the UI goroutine, so the worst input matters: many tiny
// fields and deep nesting, at the size limit.
func BenchmarkProtobufWorstCase(b *testing.B) {
	flat := bytes.Repeat([]byte{8, 1}, maxInput/2)
	nested := bytes.Repeat([]byte{8, 1}, maxInput/2-100)
	for range maxProtoDepth {
		nested = lenField(1, nested)
	}
	h := hdr("Content-Type", "application/x-protobuf")
	for name, data := range map[string][]byte{"flat": flat, "nested": nested} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				Body(h, data)
			}
		})
	}
}

func BenchmarkGraphQLWorstCase(b *testing.B) {
	q := "{" + string(bytes.Repeat([]byte("a "), maxOutput/2-10)) + "}"
	for b.Loop() {
		FormatGraphQL(q)
	}
}
