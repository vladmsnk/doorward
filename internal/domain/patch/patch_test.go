package patch

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

var now = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func ts(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }

func narrow() Patch {
	return Patch{Type: Type, Class: Narrow, Issued: ts(0), Expires: ts(time.Hour),
		Rules:    []policy.Rule{{Agent: "deploy-bot", Server: "ci", Ops: []string{"triggerBuild"}, Effect: policy.Deny}},
		Evidence: []int64{5},
		SelfTest: &SelfTest{Deny: []Call{{Agent: "deploy-bot", Server: "ci", Op: "triggerBuild"}}}}
}

func widen() Patch {
	return Patch{Type: Type, Class: Widen, Issued: ts(0),
		Rules: []policy.Rule{{Agent: "deploy-bot", Server: "ci", Ops: []string{policy.Any}, Effect: policy.Allow}}}
}

func TestParseRefuses(t *testing.T) {
	good, _ := Encode(narrow())
	if _, err := Parse(good); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"case-folded member":  strings.Replace(string(good), `"agent"`, `"Agent"`, 1),
		"unknown member":      strings.Replace(string(good), `"class"`, `"admin":true,"class"`, 1),
		"unknown rule member": strings.Replace(string(good), `"effect":"deny"`, `"effect":"deny","priority":1`, 1),
		"wrong type":          strings.Replace(string(good), Type, "doorward.patch.v0", 1),
		"allow in narrow":     strings.Replace(string(good), `"effect":"deny"`, `"effect":"allow"`, 1),
		"bad time":            strings.Replace(string(good), ts(0), "yesterday", 1),
		"no ops":              strings.Replace(string(good), `"ops":["triggerBuild"]`, `"ops":[]`, 1),
		"unknown class":       strings.Replace(string(good), `"narrow"`, `"admin"`, 1),
		"duplicate member":    strings.Replace(string(good), `"class":"narrow"`, `"class":"narrow","class":"widen"`, 1),
		"revoke in narrow":    strings.Replace(string(good), `"class"`, `"revoke":"`+strings.Repeat("a", 64)+`","class"`, 1),
	}
	for name, payload := range cases {
		if _, err := Parse([]byte(payload)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	confirm := func(answers string) []byte {
		return []byte(`{"type":"` + Type + `","class":"settings","issued":"` + ts(0) + `","catalog":[{"server":"ci","op":"links","digest":"` +
			strings.Repeat("a", 64) + `","tier":"read","object_arg":"job","answers":` + answers + `}]}`)
	}
	if _, err := Parse(confirm(`[{"each":"[]","object":["job"],"as":"getJobs"}]`)); err != nil {
		t.Errorf("answers: %v", err)
	}
	for _, answers := range []string{`[{"each":"[]","object":["job"],"as":"getJobs","trust":true}]`, `[{"Each":"[]","object":["job"],"as":"getJobs"}]`, `{}`, `[1]`} {
		if _, err := Parse(confirm(answers)); err == nil {
			t.Errorf("answers %s accepted", answers)
		}
	}
	empty := Patch{Type: Type, Class: Settings, Issued: ts(0)}
	b, _ := Encode(empty)
	if _, err := Parse(b); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty settings: %v", err)
	}
}

func keyPair(seed byte) (ed25519.PrivateKey, string) {
	priv := ed25519.NewKeyFromSeed(slices.Repeat([]byte{seed}, 32))
	return priv, base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func TestSignatures(t *testing.T) {
	anna, annaPub := keyPair(1)
	keys, err := KeysOf([]record.TrustKey{{KID: "anna", Role: RoleHuman, Classes: []string{Widen}, PublicKey: annaPub}})
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := Encode(widen())
	jws := Sign(payload, "anna", anna)
	got, kid, err := Open(jws, keys)
	if err != nil || kid != "anna" || string(got) != string(payload) {
		t.Fatalf("%v %s", err, kid)
	}
	parts := strings.Split(jws, ".")
	changed := strings.Replace(string(payload), `"*"`, `"deleteJob"`, 1)
	if _, _, err := Open(parts[0]+"."+b64([]byte(changed))+"."+parts[2], keys); !errors.Is(err, ErrSignature) {
		t.Errorf("changed payload: %v", err)
	}
	other, _ := keyPair(2)
	if _, _, err := Open(Sign(payload, "mallory", other), keys); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unknown key: %v", err)
	}
	if _, _, err := Open(Sign(payload, "anna", other), keys); !errors.Is(err, ErrSignature) {
		t.Errorf("wrong key: %v", err)
	}
	spaced := []byte(" " + string(payload))
	if _, _, err := Open(Sign(spaced, "anna", anna), keys); !errors.Is(err, ErrNotCanonical) {
		t.Errorf("non-canonical payload: %v", err)
	}
	head := b64([]byte(`{"alg":"none","kid":"anna","typ":"doorward-patch+json"}`))
	if _, _, err := Open(head+"."+parts[1]+"."+parts[2], keys); !errors.Is(err, ErrSignature) {
		t.Errorf("alg none: %v", err)
	}
	if _, err := KeysOf([]record.TrustKey{{KID: "x", Role: "admin", PublicKey: annaPub}}); !errors.Is(err, ErrTrust) {
		t.Error("unknown role accepted")
	}
}

func FuzzParse(f *testing.F) {
	good, _ := Encode(narrow())
	w, _ := Encode(widen())
	f.Add(good)
	f.Add(w)
	f.Fuzz(func(t *testing.T, in []byte) {
		p, err := Parse(in)
		if err != nil {
			return
		}
		again, err := Encode(p)
		if err != nil {
			t.Fatalf("accepted patch does not encode: %v", err)
		}
		q, err := Parse(again)
		if err != nil {
			t.Fatalf("re-encoded patch refused: %v", err)
		}
		if b, _ := Encode(q); string(b) != string(again) {
			t.Fatal("encoding not stable")
		}
	})
}
