package decode

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/TsaH0/ouroboros/internal/httpenc"
)

// Wire types of the protobuf encoding.
const (
	wireVarint = 0
	wire64     = 1
	wireBytes  = 2
	wireGroup  = 3
	wireEnd    = 4
	wire32     = 5
)

// maxProtoDepth bounds nested messages.
const maxProtoDepth = 32

// maxProtoBytes bounds how much of a field that is not text is shown.
const maxProtoBytes = 64

type protoField struct {
	num   uint64
	wire  int
	value uint64 // varint, 32 or 64 bits
	data  []byte // bytes or the inside of a group
}

// readField reads the field at the start of b and returns its length, or 0 if
// there is no valid field.
func readField(b []byte, depth int) (f protoField, n int) {
	key, n := binary.Uvarint(b)
	f.num, f.wire = key>>3, int(key&7)
	if n <= 0 || f.num == 0 || f.num > 1<<29-1 {
		return f, 0
	}
	rest := b[n:]
	switch f.wire {
	case wireVarint:
		v, m := binary.Uvarint(rest)
		if m <= 0 {
			return f, 0
		}
		f.value = v
		return f, n + m
	case wire64:
		if len(rest) < 8 {
			return f, 0
		}
		f.value = binary.LittleEndian.Uint64(rest)
		return f, n + 8
	case wire32:
		if len(rest) < 4 {
			return f, 0
		}
		f.value = uint64(binary.LittleEndian.Uint32(rest))
		return f, n + 4
	case wireBytes:
		size, m := binary.Uvarint(rest)
		if m <= 0 || size > uint64(len(rest)-m) {
			return f, 0
		}
		f.data = rest[m : m+int(size)]
		return f, n + m + int(size)
	case wireGroup:
		if depth >= maxProtoDepth {
			return f, 0
		}
		for off := 0; ; {
			inner, m := readField(rest[off:], depth+1)
			if m == 0 {
				return f, 0
			}
			if inner.wire == wireEnd {
				if inner.num != f.num {
					return f, 0
				}
				f.data = rest[:off]
				return f, n + off + m
			}
			off += m
		}
	case wireEnd:
		return f, n
	}
	return f, 0
}

// isMessage reports whether all of b reads as fields.
func isMessage(b []byte, depth int) bool {
	for len(b) > 0 {
		f, n := readField(b, depth)
		if n == 0 || f.wire == wireEnd {
			return false
		}
		b = b[n:]
	}
	return true
}

// Protobuf renders a message without its schema, so fields have numbers
// instead of names. The encoding does not say whether a field holds text, bytes
// or a nested message; the most plausible reading is shown. Bytes that could
// not be read are counted at the end. ok is false if there is no field at all.
func Protobuf(b []byte) (text string, ok bool) {
	var out output
	rest := writeFields(&out, b, 0)
	if rest == len(b) {
		return "", false
	}
	if rest > 0 && !out.full {
		out.add(fmt.Sprintf("… %d bytes could not be read as protobuf\n", rest))
	}
	return out.text(), true
}

// writeFields renders the fields of b and returns how many bytes were left.
func writeFields(out *output, b []byte, depth int) int {
	indent := strings.Repeat("  ", depth)
	for len(b) > 0 && !out.full {
		f, n := readField(b, depth)
		if n == 0 || f.wire == wireEnd {
			break
		}
		b = b[n:]
		out.add(indent, strconv.FormatUint(f.num, 10))
		nested := f.wire == wireGroup
		if f.wire == wireBytes && len(f.data) > 0 && depth < maxProtoDepth && isMessage(f.data, depth+1) {
			// Text rarely parses as a message by chance. The reverse happens: a
			// nested message can start with a tag and a length that are both
			// printable, but then the tag is a line break or a tab.
			nested = !isText(f.data) || f.data[0] < ' '
		}
		if nested {
			out.add(" {\n")
			writeFields(out, f.data, depth+1)
			out.add(indent, "}\n")
			continue
		}
		out.add(": ", f.scalar(), "\n")
	}
	return len(b)
}

func (f protoField) scalar() string {
	switch f.wire {
	case wireVarint:
		if int64(f.value) < 0 {
			return fmt.Sprintf("%d (int %d)", f.value, int64(f.value))
		}
		return strconv.FormatUint(f.value, 10)
	case wire32:
		return fmt.Sprintf("0x%08x (%s)", f.value, number(float64(math.Float32frombits(uint32(f.value))), 32, int64(int32(f.value))))
	case wire64:
		return fmt.Sprintf("0x%016x (%s)", f.value, number(math.Float64frombits(f.value), 64, int64(f.value)))
	}
	if isText(f.data) {
		return strconv.Quote(string(f.data))
	}
	shown := f.data[:min(len(f.data), maxProtoBytes)]
	s := fmt.Sprintf("%d bytes % x", len(f.data), shown)
	if len(shown) < len(f.data) {
		s += " …"
	}
	return s
}

// number names the likelier reading of a fixed-size field: a float of ordinary
// magnitude, or else an integer.
func number(f float64, bits int, i int64) string {
	if a := math.Abs(f); a > 1e-6 && a < 1e15 {
		return "float " + strconv.FormatFloat(f, 'g', -1, bits)
	}
	return fmt.Sprintf("int %d", i)
}

func isText(b []byte) bool {
	return utf8.Valid(b) && bytes.IndexFunc(b, func(r rune) bool {
		return !unicode.IsPrint(r) && r != '\n' && r != '\r' && r != '\t'
	}) < 0
}

// maxGRPCMessage bounds one decompressed gRPC message.
const maxGRPCMessage = 1 << 20

// grpc splits a gRPC or gRPC-Web body into its messages. Each has a 5-byte
// prefix: flags and length.
func grpc(mime, encoding string, data []byte) (View, bool) {
	if strings.HasPrefix(mime, "application/grpc-web-text") {
		data = decodeBase64Parts(data)
	}
	var out output
	for i := 1; len(data) > 0 && !out.full; i++ {
		if len(data) < 5 || data[0]&^0x81 != 0 {
			if i == 1 {
				return View{}, false
			}
			out.add(fmt.Sprintf("… %d bytes could not be read as gRPC\n", len(data)))
			break
		}
		flags, size := data[0], int64(binary.BigEndian.Uint32(data[1:]))
		data = data[5:]
		msg := data[:min(size, int64(len(data)))]
		data = data[len(msg):]
		if flags&0x80 != 0 {
			out.add("trailers\n", strings.ReplaceAll(string(msg), "\r\n", "\n"), "\n")
			continue
		}
		cut := ""
		if int64(len(msg)) < size {
			cut = fmt.Sprintf(", only %d captured", len(msg))
		}
		out.add(fmt.Sprintf("message %d · %d bytes%s\n", i, size, cut))
		if flags&1 != 0 {
			plain, complete, err := httpenc.Decode(map[string][]string{"Content-Encoding": {encoding}}, msg, maxGRPCMessage)
			if err != nil {
				out.add(fmt.Sprintf("compressed with %q, not decoded: %v\n\n", encoding, err))
				continue
			}
			if !complete {
				out.add("(decompressed only in part)\n")
			}
			msg = plain
		}
		out.add(grpcMessage(mime, msg), "\n\n")
	}
	return View{Kind: "gRPC", Text: out.text()}, true
}

func grpcMessage(mime string, msg []byte) string {
	if len(msg) == 0 {
		return "(empty)"
	}
	if strings.HasSuffix(mime, "+json") {
		return indentJSON(msg)
	}
	if text, ok := Protobuf(msg); ok {
		return text
	}
	return protoField{wire: wireBytes, data: msg}.scalar()
}

// decodeBase64Parts decodes base64 that was encoded in parts, each with its own
// padding, up to the first error.
func decodeBase64Parts(s []byte) []byte {
	var out []byte
	for quad := range bytes.SplitSeq(bytes.ReplaceAll(s, []byte("="), []byte("=\x00")), []byte{0}) {
		// A part ends at its padding; "==" leaves a lone "=" behind.
		part := bytes.TrimRight(quad, "=")
		b, err := base64.RawStdEncoding.DecodeString(string(part))
		out = append(out, b...)
		if err != nil {
			break
		}
	}
	return out
}
