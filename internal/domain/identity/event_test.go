package identity

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

const (
	caep = "https://schemas.openid.net/secevent/caep/event-type/"
	risc = "https://schemas.openid.net/secevent/risc/event-type/"
)

type obj = map[string]any

var (
	stream = Stream{Audience: []string{"doorward/s1"}, Critical: []string{"user"}}
	anna   = obj{"format": "iss_sub", "iss": pol.Issuer, "sub": "anna"}
	s1     = obj{"format": "opaque", "id": "s-1"}
)

// event is what Keycloak 26.8.4 sends when a person logs out.
func event(name string, subject any) obj {
	return obj{
		"jti": "e-1", "iss": pol.Issuer, "iat": now.Unix(), "aud": "doorward/s1", "txn": "x", "sub_id": subject,
		"events": obj{name: obj{"event_timestamp": now.Unix() - 3, "initiating_entity": "user", "reason_admin": obj{"en": "User logout"}}},
	}
}

func with(o obj, more obj) obj {
	o = maps.Clone(o)
	for k, v := range more {
		if v == nil {
			delete(o, k)
		} else {
			o[k] = v
		}
	}
	return o
}

func TestEventsAreRead(t *testing.T) {
	signers, ks := keys(t)
	r1 := signers[0]
	happened := now.Add(-3 * time.Second)
	annaOut := event(caep+SessionRevoked, obj{"format": "complex", "user": anna, "session": s1})
	at := func(ts any) obj {
		return with(event(risc+AccountDisabled, anna), obj{"events": obj{risc + AccountDisabled: obj{"event_timestamp": ts}}})
	}
	cases := []struct {
		name   string
		claims obj
		want   Event
	}{
		{"a session and its person", annaOut, Event{Name: SessionRevoked, Session: "s-1", Subject: "anna", Before: happened}},
		{"every session of a person, as Keycloak says it", event(caep+SessionRevoked, obj{"format": "complex", "user": anna, "session": obj{"format": "opaque", "id": "ALL"}}),
			Event{Name: SessionRevoked, Subject: "anna", Before: happened}},
		{"a session alone", event(caep+SessionRevoked, s1), Event{Name: SessionRevoked, Session: "s-1", Before: happened}},
		{"a person alone", event(caep+SessionRevoked, anna), Event{Name: SessionRevoked, Subject: "anna", Before: happened}},
		{"members that are not critical", event(caep+SessionRevoked, obj{"format": "complex", "user": anna, "tenant": obj{"format": "opaque", "id": "t"}}),
			Event{Name: SessionRevoked, Subject: "anna", Before: happened}},
		{"disabled", event(risc+AccountDisabled, anna), Event{Name: AccountDisabled, Subject: "anna", Before: happened}},
		{"purged", event(risc+AccountPurged, anna), Event{Name: AccountPurged, Subject: "anna", Before: happened}},
		{"disabled, a session beside the person", event(risc+AccountDisabled, obj{"format": "complex", "user": anna, "session": s1}), Event{Name: AccountDisabled, Subject: "anna", Before: happened}},
		{"no time of its own", at(nil), Event{Name: AccountDisabled, Subject: "anna", Before: now}},
		{"a time after it was issued", at(now.Unix() + 5), Event{Name: AccountDisabled, Subject: "anna", Before: now}},
		{"a time in milliseconds", at(now.UnixMilli()), Event{Name: AccountDisabled, Subject: "anna", Before: now}},
		{"time zero", at(0), Event{Name: AccountDisabled, Subject: "anna", Before: now}},
		{"several audiences", with(annaOut, obj{"aud": []string{"other", "doorward/s1"}}), Event{Name: SessionRevoked, Session: "s-1", Subject: "anna", Before: happened}},
		{"a kind doorward does not act on", event(caep+"credential-change", anna), Event{}},
		{"a verification event", event("https://schemas.openid.net/secevent/ssf/event-type/verification", obj{"format": "opaque", "id": "stream"}), Event{}},
	}
	for _, x := range cases {
		tok, _ := SignTyped("secevent+jwt", x.claims, r1.alg, r1.kid, r1.key)
		x.want.JTI, x.want.Issuer = "e-1", pol.Issuer
		if got, err := VerifyEvent(tok, ks, pol.Issuer, stream, now); err != nil || got != x.want {
			t.Errorf("%s: %+v, %v, want %+v", x.name, got, err, x.want)
		}
	}
	for _, typ := range []string{"application/secevent+jwt", "SecEvent+JWT"} {
		tok, _ := SignTyped(typ, annaOut, r1.alg, r1.kid, r1.key)
		if _, err := VerifyEvent(tok, ks, pol.Issuer, stream, now); err != nil {
			t.Errorf("typ %s: %v", typ, err)
		}
	}
}

func TestEventsRefused(t *testing.T) {
	signers, ks := keys(t)
	r1 := signers[0]
	good := event(caep+SessionRevoked, obj{"format": "complex", "user": anna, "session": s1})
	about := func(subject any) obj { return event(caep+SessionRevoked, subject) }
	type o = obj
	cases := []struct {
		name   string
		claims obj
		want   error
	}{
		{"another issuer", with(good, o{"iss": "https://evil.example"}), ErrIssuer},
		{"the issuer with a slash", with(good, o{"iss": pol.Issuer + "/"}), ErrIssuer},
		{"another receiver", with(good, o{"aud": "someone/s1"}), ErrAudience},
		{"no audience", with(good, o{"aud": nil}), ErrAudience},
		{"with an expiry", with(good, o{"exp": now.Add(time.Hour).Unix()}), ErrNotEvent},
		{"with a sub", with(good, o{"sub": "anna"}), ErrNotEvent},
		{"no id", with(good, o{"jti": nil}), ErrEventForm},
		{"an id of another type", with(good, o{"jti": 7}), ErrEventForm},
		{"a very long id", with(good, o{"jti": strings.Repeat("x", 513)}), ErrEventForm},
		{"no issue time", with(good, o{"iat": nil}), ErrEventForm},
		{"issued in the future", with(good, o{"iat": now.Add(2 * time.Minute).Unix()}), ErrNotYet},
		{"no events", with(good, o{"events": nil}), ErrEventForm},
		{"an empty list of events", with(good, o{"events": o{}}), ErrEventForm},
		{"two events", with(good, o{"events": o{caep + SessionRevoked: o{}, risc + AccountDisabled: o{}}}), ErrEventForm},
		{"an event that is no object", with(good, o{"events": o{caep + SessionRevoked: "yes"}}), ErrEventForm},
		{"no subject", about(nil), ErrEventSubject},
		{"a person of another issuer", about(o{"format": "iss_sub", "iss": "https://evil.example", "sub": "anna"}), ErrEventSubject},
		{"an e-mail address", about(o{"format": "email", "email": "anna@example.com"}), ErrEventSubject},
		{"a person without a name", about(o{"format": "iss_sub", "iss": pol.Issuer, "sub": ""}), ErrEventSubject},
		{"every session of nobody", about(o{"format": "opaque", "id": "ALL"}), ErrEventSubject},
		{"a session without an id", about(o{"format": "complex", "user": anna, "session": o{"format": "opaque"}}), ErrEventSubject},
		{"a session in a form doorward does not know", about(o{"format": "complex", "user": anna, "session": o{"format": "uri", "uri": "x"}}), ErrEventSubject},
		{"a person doorward cannot match, beside a session", about(o{"format": "complex", "user": o{"format": "email", "email": "a"}, "session": s1}), ErrEventSubject},
		{"only a device", about(o{"format": "complex", "device": s1}), ErrEventSubject},
		{"an account named like a session", event(risc+AccountDisabled, s1), ErrEventSubject},
	}
	for _, x := range cases {
		tok, _ := SignTyped("secevent+jwt", x.claims, r1.alg, r1.kid, r1.key)
		if e, err := VerifyEvent(tok, ks, pol.Issuer, stream, now); !errors.Is(err, x.want) || e != (Event{}) {
			t.Errorf("%s: %+v, %v, want %v", x.name, e, err, x.want)
		}
	}

	sign := func(typ, kid string, by signer) string {
		tok, _ := SignTyped(typ, good, by.alg, kid, by.key)
		return tok
	}
	ok := sign("secevent+jwt", r1.kid, r1)
	parts := strings.Split(ok, ".")
	other, _ := SignTyped("secevent+jwt", with(good, obj{"jti": "e-2"}), r1.alg, r1.kid, r1.key)
	device := event(caep+SessionRevoked, obj{"format": "complex", "user": anna, "device": s1})
	tokens := []struct {
		name, token string
		stream      Stream
		want        error
	}{
		{"typ JWT", sign("JWT", r1.kid, r1), stream, ErrNotEvent},
		{"typ of an access token", sign("at+jwt", r1.kid, r1), stream, ErrNotEvent},
		{"an unknown key", sign("secevent+jwt", "nobody", r1), stream, ErrKid},
		{"signed with another key", sign("secevent+jwt", signers[2].kid, r1), stream, ErrKeyType},
		{"changed after signing", strings.Split(other, ".")[0] + "." + strings.Split(other, ".")[1] + "." + parts[2], stream, ErrSignature},
		{"no signature", parts[0] + "." + parts[1] + ".", stream, ErrSignature},
		{"not a token", "x", stream, ErrForm},
		{"a stream without an audience", ok, Stream{}, ErrAudience},
		{"an empty audience", ok, Stream{Audience: []string{""}}, ErrAudience},
	}
	for _, x := range tokens {
		if e, err := VerifyEvent(x.token, ks, pol.Issuer, x.stream, now); !errors.Is(err, x.want) || e != (Event{}) {
			t.Errorf("%s: %+v, %v, want %v", x.name, e, err, x.want)
		}
	}
	tok, _ := SignTyped("secevent+jwt", device, r1.alg, r1.kid, r1.key)
	if _, err := VerifyEvent(tok, ks, pol.Issuer, stream, now); err != nil {
		t.Errorf("a device that is not critical: %v", err)
	}
	if _, err := VerifyEvent(tok, ks, pol.Issuer, Stream{Audience: stream.Audience, Critical: []string{"device"}}, now); !errors.Is(err, ErrEventSubject) {
		t.Errorf("a critical member doorward does not know: %v", err)
	}
}

func TestAnEventIsNoAccessToken(t *testing.T) {
	signers, ks := keys(t)
	r1 := signers[0]
	for name, tok := range map[string]func() (string, error){
		"by its typ":    func() (string, error) { return SignTyped("secevent+jwt", claims(), r1.alg, r1.kid, r1.key) },
		"by its events": func() (string, error) { return Sign(with(claims(), obj{"events": obj{}}), r1.alg, r1.kid, r1.key) },
	} {
		raw, _ := tok()
		if _, err := Verify(raw, ks, pol, now); !errors.Is(err, ErrEventToken) {
			t.Errorf("%s: %v (T-20)", name, err)
		}
	}
}

func TestCovers(t *testing.T) {
	at := func(d time.Duration) *float64 { x := float64(now.Add(d).Unix()); return &x }
	session := Event{Name: SessionRevoked, Session: "s-1", Subject: "anna", Before: now}
	person := Event{Name: AccountDisabled, Subject: "anna", Before: now}
	cases := []struct {
		name  string
		event Event
		token Claims
		want  bool
	}{
		{"the session", session, Claims{Sid: "s-1", Sub: "anna", Iat: at(0)}, true},
		{"the session, a token renewed later", session, Claims{Sid: "s-1", Sub: "anna", Iat: at(time.Minute)}, true},
		{"another session of the person", session, Claims{Sid: "s-2", Sub: "anna", Iat: at(0)}, false},
		{"a token without a session", session, Claims{Sub: "anna", Iat: at(0)}, false},
		{"the person, issued before", person, Claims{Sub: "anna", Iat: at(-time.Hour)}, true},
		{"the person, issued in the same second", person, Claims{Sub: "anna", Iat: at(0)}, true},
		{"the person, issued after", person, Claims{Sub: "anna", Iat: at(time.Second)}, false},
		{"another person", person, Claims{Sub: "bob", Iat: at(-time.Hour)}, false},
		{"no issue time", person, Claims{Sub: "anna"}, false},
		{"a token about nobody", Event{Name: AccountDisabled, Before: now}, Claims{Iat: at(-time.Hour)}, false},
		{"a kind doorward does not act on", Event{Subject: "anna", Session: "s-1", Before: now}, Claims{Sid: "s-1", Sub: "anna", Iat: at(0)}, false},
	}
	for _, x := range cases {
		if got := x.event.Covers(x.token); got != x.want {
			t.Errorf("%s: %v", x.name, got)
		}
	}
}

// FuzzVerifyEvent: whatever a signed payload says, an accepted event
// names a session or a person of the issuer, is not from the future, and
// covers no token of anybody else.
func FuzzVerifyEvent(f *testing.F) {
	pub, key, _ := ed25519.GenerateKey(nil)
	ks := KeySet{"k": {Alg: "EdDSA", Public: pub}}
	for _, c := range []obj{event(caep+SessionRevoked, obj{"format": "complex", "user": anna, "session": s1}), event(risc+AccountDisabled, anna), event(caep+SessionRevoked, s1)} {
		raw, _ := json.Marshal(c)
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		var c obj
		if json.Unmarshal(payload, &c) != nil {
			return
		}
		tok, err := SignTyped("secevent+jwt", c, "EdDSA", "k", key)
		if err != nil {
			return
		}
		e, err := VerifyEvent(tok, ks, pol.Issuer, stream, now)
		if err != nil {
			if e != (Event{}) {
				t.Fatalf("refused and yet %+v", e)
			}
			return
		}
		if e.Issuer != pol.Issuer || e.JTI == "" || e.Before.After(now.Add(eventSlack)) || (e.Name != "" && e.Session == "" && e.Subject == "") {
			t.Fatalf("%s gave %+v", payload, e)
		}
		early := float64(1)
		if e.Covers(Claims{Sub: "somebody\x00else", Sid: "another\x00session", Iat: &early}) || e.Covers(Claims{Iat: &early}) {
			t.Fatalf("%s covers a stranger", payload)
		}
	})
}

// TestAPrivateClaimNamedEvents: RFC 8417 gives an event token an object
// of that name. Anything else is the provider's own business.
func TestAPrivateClaimNamedEvents(t *testing.T) {
	signers, ks := keys(t)
	raw, _ := Sign(with(claims(), obj{"events": []any{"build-finished"}}), signers[0].alg, signers[0].kid, signers[0].key)
	if _, err := Verify(raw, ks, pol, now); err != nil {
		t.Fatalf("a valid access token: %v", err)
	}
}
