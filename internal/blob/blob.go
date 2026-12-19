// Package blob compresses flow bodies for storage. It is shared by the store
// (writes) and the read-only MCP server (reads), so both agree on codecs.
package blob

import (
	"fmt"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// Codec names stored alongside each body row.
const (
	CodecNone = "none"
	CodecZstd = "zstd"
)

// MinCompressSize is the smallest body worth compressing; tiny bodies are
// stored as-is because a zstd frame header would make them larger.
const MinCompressSize = 64

// maxDecoded bounds a decoded body. Captured bodies are capped at 10 MiB by
// the proxy, so anything bigger is a corrupt or hostile database.
const maxDecoded = 64 << 20

var (
	once    sync.Once
	encoder *zstd.Encoder
	decoder *zstd.Decoder
	initErr error
)

func setup() {
	once.Do(func() {
		encoder, initErr = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
		if initErr != nil {
			return
		}
		decoder, initErr = zstd.NewReader(nil, zstd.WithDecoderConcurrency(0), zstd.WithDecoderMaxMemory(maxDecoded))
	})
}

// Encode returns the codec and stored bytes for a body. nil stays nil.
func Encode(b []byte) (string, []byte) {
	if b == nil {
		return CodecNone, nil
	}
	if len(b) < MinCompressSize {
		return CodecNone, b
	}
	setup()
	if initErr != nil {
		return CodecNone, b
	}
	out := encoder.EncodeAll(b, make([]byte, 0, len(b)/2))
	if len(out) >= len(b) {
		return CodecNone, b
	}
	return CodecZstd, out
}

// Decode reverses Encode.
func Decode(codec string, b []byte) ([]byte, error) {
	switch codec {
	case "", CodecNone:
		return b, nil
	case CodecZstd:
		if b == nil {
			return nil, nil
		}
		setup()
		if initErr != nil {
			return nil, initErr
		}
		out, err := decoder.DecodeAll(b, nil)
		if err != nil {
			return nil, fmt.Errorf("zstd decode: %w", err)
		}
		if out == nil {
			out = []byte{}
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown body codec %q", codec)
}

// EncodeZstd always compresses b (used to keep a stored row single-codec).
func EncodeZstd(b []byte) []byte {
	if b == nil {
		return nil
	}
	setup()
	return encoder.EncodeAll(b, nil)
}
