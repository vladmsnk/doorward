package identity

import (
	"errors"
	"slices"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

// Security events doorward acts on, by the name a signal record gives them.
const (
	SessionRevoked  = "session-revoked"
	AccountDisabled = "account-disabled"
	AccountPurged   = "account-purged"
)

// EventTypes are the same events as the provider names them (CAEP, RISC).
var EventTypes = map[string]string{
	"https://schemas.openid.net/secevent/caep/event-type/session-revoked":  SessionRevoked,
	"https://schemas.openid.net/secevent/risc/event-type/account-disabled": AccountDisabled,
	"https://schemas.openid.net/secevent/risc/event-type/account-purged":   AccountPurged,
}

const (
	eventType  = "secevent+jwt"
	eventSlack = time.Minute
	maxEventID = 512

	// everySession is what Keycloak names as the session when all of a
	// person's sessions end at once.
	everySession = "ALL"
)

var (
	ErrEventToken   = errors.New("identity: a security event is no access token")
	ErrNotEvent     = errors.New("identity: not a security event token")
	ErrEventForm    = errors.New("identity: not a well-formed security event")
	ErrEventSubject = errors.New("identity: the event names no session or person doorward can match")
	ErrNoIat        = errors.New("identity: no issue time, so no event can be held against the token")
)

// Stream is what a transmitter says of its event stream: whom its events
// are for, and which members of a subject a receiver must understand.
type Stream struct {
	Audience []string
	Critical []string
}

// Event is an accepted security event. Name is empty for a kind doorward
// does not act on.
type Event struct {
	JTI, Issuer, Name string
	// Session is the provider session it ended. If empty, it covers the
	// tokens of Subject issued at or before Before.
	Session string
	Subject string
	Before  time.Time
}

// Covers reports whether the event withdrew a token.
func (e Event) Covers(c Claims) bool {
	switch {
	case e.Name == "":
		return false
	case e.Session != "":
		return c.Sid == e.Session
	default:
		return e.Subject != "" && c.Sub == e.Subject && c.Iat != nil && !timeOf(*c.Iat).After(e.Before)
	}
}

func timeOf(seconds float64) time.Time { return time.UnixMilli(int64(seconds * 1000)).UTC() }

// VerifyEvent checks a security event token (RFC 8417, Shared Signals
// 1.0) and reads whom it is about.
func VerifyEvent(token string, keys KeySet, issuer string, s Stream, now time.Time) (Event, error) {
	p, err := parse(token)
	if err != nil {
		return Event{}, err
	}
	if p.typ != eventType {
		return Event{}, ErrNotEvent
	}
	if err := checkSignature(p, keys); err != nil {
		return Event{}, err
	}
	c := p.claims
	if c.Iss != issuer {
		return Event{}, ErrIssuer
	}
	if !slices.ContainsFunc(s.Audience, func(a string) bool { return a != "" && slices.Contains(c.Aud, a) }) {
		return Event{}, ErrAudience
	}
	if p.payload.Get("exp") != nil || p.payload.Get("sub") != nil {
		return Event{}, ErrNotEvent
	}
	e := Event{JTI: str(p.payload.Get("jti")), Issuer: c.Iss}
	events := p.payload.Get("events")
	if e.JTI == "" || len(e.JTI) > maxEventID || c.Iat == nil || *c.Iat <= 0 || events == nil || !events.IsObject() || len(events.Members()) != 1 {
		return Event{}, ErrEventForm
	}
	issued := timeOf(*c.Iat)
	if issued.After(now.Add(eventSlack)) {
		return Event{}, ErrNotYet
	}
	event := events.Members()[0]
	if e.Name = EventTypes[event.Name]; e.Name == "" {
		return e, nil
	}
	if !event.Value.IsObject() {
		return Event{}, ErrEventForm
	}
	if err := e.about(p.payload.Get("sub_id"), s.Critical); err != nil {
		return Event{}, err
	}
	e.Before = issued
	if at := num(event.Value.Get("event_timestamp")); at != nil && *at > 0 && *at < *c.Iat {
		e.Before = timeOf(*at)
	}
	return e, nil
}

// about reads the subject (RFC 9493). It accepts a session's id and a
// person by issuer and sub, the two things a token also carries.
func (e *Event) about(id *canonical.Value, critical []string) error {
	person, session := id, (*canonical.Value)(nil)
	switch {
	case id == nil || !id.IsObject():
		return ErrEventSubject
	case str(id.Get("format")) == "complex":
		person, session = id.Get("user"), id.Get("session")
		for _, name := range critical {
			if id.Get(name) != nil && name != "user" && name != "session" {
				return ErrEventSubject
			}
		}
	case str(id.Get("format")) == "opaque" && e.Name == SessionRevoked:
		person, session = nil, id
	}
	if person != nil {
		if str(person.Get("format")) != "iss_sub" || str(person.Get("iss")) != e.Issuer || str(person.Get("sub")) == "" {
			return ErrEventSubject
		}
		e.Subject = str(person.Get("sub"))
	}
	if session != nil && e.Name == SessionRevoked {
		if str(session.Get("format")) != "opaque" || str(session.Get("id")) == "" {
			return ErrEventSubject
		}
		e.Session = str(session.Get("id"))
	}
	if e.Session == everySession {
		e.Session = ""
	}
	if e.Subject == "" && e.Session == "" {
		return ErrEventSubject
	}
	return nil
}
