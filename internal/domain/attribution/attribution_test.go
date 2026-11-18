package attribution

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

func bearer(payload string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return "Bearer " + encode([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + encode([]byte(payload)) + ".c2lnbmF0dXJl"
}

func TestActor(t *testing.T) {
	long := strings.Repeat("a", maxValueBytes+1)
	tests := []struct {
		name   string
		claims Claims
		want   record.Actor
	}{
		{"delegation", Claims{Authorization: bearer(`{"sub":"alice@example.test","act":{"sub":"svc-invoice-assistant"},"azp":"invoice-assistant"}`)},
			record.Actor{Agent: "invoice-assistant", Principal: "svc-invoice-assistant", OnBehalfOf: "alice@example.test"}},
		{"service account with a client", Claims{Authorization: bearer(`{"sub":"svc-assistant","client_id":"assistant"}`)},
			record.Actor{Agent: "assistant", Principal: "svc-assistant"}},
		{"azp before client_id", Claims{Authorization: bearer(`{"sub":"s","azp":"from-azp","client_id":"from-client-id"}`)},
			record.Actor{Agent: "from-azp", Principal: "s"}},
		{"subject only, agent from the user agent", Claims{Authorization: bearer(`{"sub":"alice"}`), UserAgent: "claude-code/2.1 (macOS; arm64)"},
			record.Actor{Agent: "claude-code/2.1", Principal: "alice"}},
		{"client name before the user agent", Claims{Authorization: bearer(`{"sub":"alice"}`), UserAgent: "node", ClientName: "Visual Studio Code"},
			record.Actor{Agent: "Visual Studio Code", Principal: "alice"}},
		{"the token's client before the client's own name", Claims{Authorization: bearer(`{"sub":"alice","azp":"registered-client"}`), ClientName: "whatever it says"},
			record.Actor{Agent: "registered-client", Principal: "alice"}},
		{"scheme in another case, padded payload", Claims{Authorization: strings.Replace(bearer(`{"sub":"alice"}`), "Bearer", "bearer", 1) + "=="},
			record.Actor{Principal: "alice"}},
		{"payload with padding", Claims{Authorization: "Bearer aGVhZGVy." + base64.URLEncoding.EncodeToString([]byte(`{"sub":"al"}`)) + ".c2ln"},
			record.Actor{Principal: "al"}},

		{"no token", Claims{UserAgent: "curl/8.5.0"}, record.Actor{Agent: "curl/8.5.0"}},
		{"nothing at all", Claims{}, record.Actor{}},
		{"an API key", Claims{Authorization: "Bearer sk_live_51Hxyz"}, record.Actor{}},
		{"basic credentials", Claims{Authorization: "Basic YWxpY2U6c2VjcmV0"}, record.Actor{}},
		{"two parts", Claims{Authorization: "Bearer aGVhZGVy.e30"}, record.Actor{}},
		{"payload that is not base64", Claims{Authorization: "Bearer a.%%%.c"}, record.Actor{}},
		{"payload that is not JSON", Claims{Authorization: "Bearer a." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":`)) + ".c"}, record.Actor{}},
		{"payload that is an array", Claims{Authorization: bearer(`["sub","alice"]`)}, record.Actor{}},
		{"payload with two subjects", Claims{Authorization: bearer(`{"sub":"alice","sub":"mallory"}`)}, record.Actor{}},
		{"subject in another case", Claims{Authorization: bearer(`{"Sub":"mallory","SUB":"mallory"}`)}, record.Actor{}},
		{"subject that is not text", Claims{Authorization: bearer(`{"sub":42,"azp":["a"],"act":"svc"}`)}, record.Actor{}},
		{"actor with two subjects", Claims{Authorization: bearer(`{"sub":"alice","act":{"sub":"a","sub":"b"}}`)}, record.Actor{}},
		{"actor without a subject", Claims{Authorization: bearer(`{"sub":"alice","act":{"name":"svc"}}`)}, record.Actor{Principal: "alice"}},
		{"empty subject", Claims{Authorization: bearer(`{"sub":"","azp":""}`)}, record.Actor{}},
		{"subject too long", Claims{Authorization: bearer(`{"sub":"` + long + `","azp":"ok"}`)}, record.Actor{Agent: "ok"}},
		{"subject with a line break", Claims{Authorization: bearer(`{"sub":"alice\nseq: 0","azp":"ok"}`)}, record.Actor{Agent: "ok"}},
		{"client name with a control character", Claims{ClientName: "vs\x00code", UserAgent: "node"}, record.Actor{Agent: "node"}},
		{"user agent too long", Claims{UserAgent: long}, record.Actor{}},
		{"token too long", Claims{Authorization: bearer(`{"sub":"alice","pad":"` + strings.Repeat("x", maxTokenBytes) + `"}`)}, record.Actor{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.want.Grade = record.GradeAsserted
			if got := Actor(tt.claims); got != tt.want {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func FuzzActor(f *testing.F) {
	f.Add(bearer(`{"sub":"alice","act":{"sub":"svc"},"azp":"app"}`), "claude-code/2.1", "Claude Code")
	f.Add("Bearer a.b.c", "", "")
	f.Add("", "\x00", strings.Repeat("n", 300))
	f.Fuzz(func(t *testing.T, authorization, userAgent, clientName string) {
		actor := Actor(Claims{Authorization: authorization, UserAgent: userAgent, ClientName: clientName})
		if actor.Grade != record.GradeAsserted || actor.Device != "" {
			t.Fatalf("actor %+v", actor)
		}
		for _, value := range []string{actor.Agent, actor.Principal, actor.OnBehalfOf} {
			if value != plain(value) {
				t.Fatalf("a record would hold %q", value)
			}
		}
		if actor.OnBehalfOf != "" && actor.Principal == "" {
			t.Fatalf("acted for %q by nobody", actor.OnBehalfOf)
		}
	})
}
