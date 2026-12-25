package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// transmitter is the provider's side of Shared Signals, no larger than
// the demo needs: one event stream, polled by the client doorward.
type transmitter struct {
	issuer string
	sign   func(claims map[string]any) (string, error)

	mu       sync.Mutex
	access   string
	disabled map[string]bool
	pending  map[string]string
}

const disabledEvent = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"

func (t *transmitter) routes(mux *http.ServeMux) {
	stream := fmt.Sprintf(`{"stream_id":"demo","iss":%q,"aud":"doorward/demo","events_delivered":[%q],"delivery":{"method":"urn:ietf:rfc:8936","endpoint_url":%q}}`,
		t.issuer, disabledEvent, t.issuer+"/ssf/poll")
	mux.HandleFunc("GET /.well-known/ssf-configuration", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, fmt.Sprintf(`{"issuer":%q,"configuration_endpoint":%q}`, t.issuer, t.issuer+"/ssf/streams"))
	})
	mux.HandleFunc("GET /ssf/streams", t.forDoorward(func(w http.ResponseWriter, _ *http.Request) { answer(w, "["+stream+"]") }))
	mux.HandleFunc("POST /ssf/poll", t.forDoorward(t.poll))
}

func answer(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, body)
}

func (t *transmitter) forDoorward(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t.mu.Lock()
		defer t.mu.Unlock()
		if token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); token == "" || token != t.access {
			http.Error(w, "only doorward may ask", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (t *transmitter) poll(w http.ResponseWriter, r *http.Request) {
	var ask struct {
		Ack     []string                   `json:"ack"`
		SetErrs map[string]json.RawMessage `json:"setErrs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&ask); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	for _, id := range ask.Ack {
		delete(t.pending, id)
	}
	for id := range ask.SetErrs {
		delete(t.pending, id)
	}
	b, _ := json.Marshal(map[string]any{"sets": t.pending})
	answer(w, string(b))
}

// disable ends an account: it gets no more tokens, and an event says so.
func (t *transmitter) disable(account string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	id := fmt.Sprintf("demo-%d", now.UnixNano())
	set, err := t.sign(map[string]any{"iss": t.issuer, "aud": "doorward/demo", "iat": now.Unix(), "jti": id,
		"sub_id": map[string]string{"format": "iss_sub", "iss": t.issuer, "sub": account},
		"events": map[string]any{disabledEvent: map[string]any{"event_timestamp": now.Unix()}}})
	if err != nil {
		return err
	}
	t.disabled[account], t.pending[id] = true, set
	return nil
}

func (t *transmitter) isDisabled(account string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.disabled[account]
}

// loggedIn remembers doorward's access token, the one that may poll.
func (t *transmitter) loggedIn(token string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.access = token
}

func newTransmitter(issuer string, sign func(string, map[string]any) (string, error)) *transmitter {
	return &transmitter{issuer: issuer, disabled: map[string]bool{}, pending: map[string]string{},
		sign: func(c map[string]any) (string, error) { return sign("secevent+jwt", c) }}
}
