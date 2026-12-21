package codec

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// JWT is a decoded (not verified) JSON Web Token.
type JWT struct {
	Header map[string]any
	Claims map[string]any
}

// ParseJWT decodes a compact JWS. It does not verify the signature.
func ParseJWT(s string) (*JWT, error) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "Bearer "))
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT (need 3 dot-separated parts)")
	}
	j := &JWT{}
	for i, dst := range []*map[string]any{&j.Header, &j.Claims} {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[i], "="))
		if err != nil {
			return nil, fmt.Errorf("JWT part %d: %w", i+1, err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return nil, fmt.Errorf("JWT part %d: %w", i+1, err)
		}
	}
	if _, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[2], "=")); err != nil {
		return nil, fmt.Errorf("JWT signature: %w", err)
	}
	return j, nil
}
