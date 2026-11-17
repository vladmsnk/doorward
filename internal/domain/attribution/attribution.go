// Package attribution says who a call came from, as far as the request
// claims. Nothing is verified. The rules are in spec/attribution.md.
package attribution

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Claims is what a request says about its sender.
type Claims struct {
	// Authorization is the header's value. It is read here and kept
	// nowhere (I-10).
	Authorization string
	UserAgent     string
	// ClientName is clientInfo.name of an initialize request.
	ClientName string
}

const (
	maxValueBytes = 256
	// A header longer than this is not a token doorward will decode.
	maxTokenBytes = 16 << 10
)

// Actor never fails: what cannot be read stays unknown (I-1).
func Actor(c Claims) record.Actor {
	actor := record.Actor{Grade: record.GradeAsserted}
	token := tokenClaims(c.Authorization)

	actor.Agent = first(token.text("azp"), token.text("client_id"), plain(c.ClientName), product(c.UserAgent))
	subject, acting := token.text("sub"), token.object("act").text("sub")
	if acting != "" {
		actor.Principal, actor.OnBehalfOf = acting, subject
	} else {
		actor.Principal = subject
	}
	return actor
}

type claims map[string]json.RawMessage

// tokenClaims returns the payload of a bearer JWT, unverified, or nothing.
func tokenClaims(authorization string) claims {
	scheme, token, found := strings.Cut(authorization, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || len(token) > maxTokenBytes {
		return nil
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	return decode(payload)
}

// decode reads a JSON object's members by their exact names. Check comes
// first: encoding/json alone would keep the last of two members with one
// name.
func decode(raw []byte) claims {
	if canonical.Check(raw) != nil {
		return nil
	}
	var c claims
	if json.Unmarshal(raw, &c) != nil {
		return nil
	}
	return c
}

func (c claims) text(name string) string {
	raw := c[name]
	if len(raw) == 0 || raw[0] != '"' {
		return ""
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	return plain(value)
}

func (c claims) object(name string) claims {
	raw := c[name]
	if len(raw) == 0 || raw[0] != '{' {
		return nil
	}
	return decode(raw)
}

// plain returns value if a record may hold it whole, and "" otherwise.
func plain(value string) string {
	if len(value) > maxValueBytes {
		return ""
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return value
}

// product is the first product of a User-Agent: "claude-code/2.1 (macOS)"
// gives "claude-code/2.1".
func product(userAgent string) string {
	name, _, _ := strings.Cut(strings.TrimSpace(userAgent), " ")
	return plain(name)
}

func first(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
