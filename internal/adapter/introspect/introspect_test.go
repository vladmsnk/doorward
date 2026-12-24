package introspect

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestActive(t *testing.T) {
	const json = "application/json"
	cases := []struct {
		name, kind, body string
		status           int
		active, fails    bool
	}{
		{"active", json, `{"active":true,"scope":"x"}`, 200, true, false},
		{"active with a charset", json + "; charset=utf-8", `{"active":true}`, 200, true, false},
		{"not active", json, `{"active":false}`, 200, false, false},
		{"says nothing", json, `{}`, 200, false, true},
		{"a string", json, `{"active":"true"}`, 200, false, true},
		{"a number", json, `{"active":1}`, 200, false, true},
		{"said twice", json, `{"active":true,"active":false}`, 200, false, true},
		{"another case", json, `{"Active":true}`, 200, false, true},
		{"a list", json, `[true]`, 200, false, true},
		{"not JSON", json, `active`, 200, false, true},
		{"a login page", "text/html", `{"active":true}`, 200, false, true},
		{"credentials refused", json, `{"active":true}`, 401, false, true},
		{"server error", json, `{"active":false}`, 500, false, true},
		{"redirected", json, ``, 307, false, true},
	}
	for _, x := range cases {
		t.Run(x.name, func(t *testing.T) {
			hits := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits++
				body, _ := io.ReadAll(r.Body)
				form, _ := url.ParseQuery(string(body))
				id, secret, _ := r.BasicAuth()
				if form.Get("token") != "tok+en/=" || form.Get("token_type_hint") != "access_token" || id != "door%3Award" || secret != "s%26cret" || r.URL.RawQuery != "" { //nolint:gosec // test values
					t.Errorf("asked %q as %s:%s at %s", body, id, secret, r.URL)
				}
				w.Header().Set("Content-Type", x.kind)
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(x.status)
				_, _ = io.WriteString(w, x.body)
			}))
			defer srv.Close()
			active, err := New(srv.URL, "door:ward", "s&cret", http.DefaultClient).Active(context.Background(), "tok+en/=")
			if active != x.active || (err != nil) != x.fails || hits != 1 {
				t.Errorf("active %v, %v, %d requests", active, err, hits)
			}
		})
	}
}

func TestActiveWaitsNoLongerThanItsCaller(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := New(srv.URL, "a", "b", http.DefaultClient).Active(ctx, "t"); err == nil {
		t.Fatal("no answer and no error")
	}
}
