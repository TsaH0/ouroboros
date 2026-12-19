package codec

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// JWT is a decoded (not verified) JSON Web Token.
type JWT struct {
	Header    map[string]any
	Claims    map[string]any
	Signature []byte
	Signed    string // header.payload, the signing input
}

// ParseJWT decodes a compact JWS. It does not verify the signature.
func ParseJWT(s string) (*JWT, error) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "Bearer "))
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT (need 3 dot-separated parts)")
	}
	j := &JWT{Signed: parts[0] + "." + parts[1]}
	for i, dst := range []*map[string]any{&j.Header, &j.Claims} {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[i], "="))
		if err != nil {
			return nil, fmt.Errorf("JWT part %d: %w", i+1, err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return nil, fmt.Errorf("JWT part %d: %w", i+1, err)
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	if err != nil {
		return nil, fmt.Errorf("JWT signature: %w", err)
	}
	j.Signature = sig
	return j, nil
}

// Alg returns the header's alg.
func (j *JWT) Alg() string {
	a, _ := j.Header["alg"].(string)
	return a
}

// VerifyHMAC checks an HS256/HS384/HS512 signature with secret.
func (j *JWT) VerifyHMAC(secret []byte) (bool, error) {
	var h func() hash.Hash
	switch j.Alg() {
	case "HS256":
		h = sha256.New
	case "HS384":
		h = sha512.New384
	case "HS512":
		h = sha512.New
	default:
		return false, fmt.Errorf("alg %q is not an HMAC algorithm", j.Alg())
	}
	m := hmac.New(h, secret)
	m.Write([]byte(j.Signed))
	return hmac.Equal(m.Sum(nil), j.Signature), nil
}
