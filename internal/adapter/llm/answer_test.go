package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDrafterAsksAgainOnlyForSoLong(t *testing.T) {
	for _, x := range []struct {
		name  string
		fails int
		ok    bool
	}{{"busy twice", 2, true}, {"always busy", 100, false}} {
		asked := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				Messages []struct{ Role, Content string }
				Effort   string `json:"reasoning_effort"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if len(in.Messages) != 4 || in.Messages[2].Role != "assistant" || in.Messages[3].Role != "user" || in.Effort != "low" {
				t.Errorf("%+v", in)
			}
			if asked++; asked <= x.fails {
				if asked%2 == 0 {
					w.WriteHeader(http.StatusTooManyRequests)
				} else {
					_, _ = w.Write([]byte(`{"error":{"code":402}}`))
				}
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{}"}}]}`))
		}))
		d := NewDrafter(srv.URL, "m", "", srv.Client())
		d.Effort, d.wait = "low", time.Millisecond
		got, err := d.Answer(context.Background(), "s", []string{"a", "b", "c"})
		if (err == nil && got == "{}") != x.ok || asked > tries {
			t.Errorf("%s: %q %v after %d", x.name, got, err, asked)
		}
		srv.Close()
	}
}
