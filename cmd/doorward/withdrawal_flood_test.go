package main

import (
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// flood keeps n refused calls of an agent under way until the returned
// function is called.
func (e *e2e) flood(n int, agent string) (stop func()) {
	quit := make(chan struct{})
	var wg sync.WaitGroup
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: n}}
	token := e.token(agent, "ci", time.Hour)
	for range n {
		wg.Go(func() {
			for {
				select {
				case <-quit:
					return
				default:
				}
				req, _ := http.NewRequest("POST", e.front+"/mcp/ci", strings.NewReader(nextBuild))
				req.Header.Set("Authorization", "Bearer "+token)
				if resp, err := client.Do(req); err == nil {
					_ = resp.Body.Close()
				}
			}
		})
	}
	return func() { close(quit); wg.Wait(); client.CloseIdleConnections() }
}

// TestAFloodDelaysNoWithdrawal (W-3): an agent without any right keeps
// 1,000 calls waiting for a database that takes 5 ms for each record.
func TestAFloodDelaysNoWithdrawal(t *testing.T) {
	for name, limit := range map[string]time.Duration{"accepted elsewhere": 3 * time.Second, "accepted here": time.Second} {
		t.Run(name, func(t *testing.T) {
			ci := newStepCI(t, 2*time.Second)
			e := startOn(t, newIDP(t), ci.srv)
			e.arrange(patchJSON("widen", `"rules":[`+buildRule+`]`))
			e.long(e.token("deploy-bot", "ci", time.Hour))
			jws := e.cmd(patchJSON("narrow", denyBuild), "patch", "sign", "--key", filepath.Join(e.dir, "anna.jwk"))
			form := e.submitForm(jws)
			e.sql(`CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.005); RETURN NEW; END $$;
				CREATE TRIGGER slow BEFORE INSERT ON doorward_journal FOR EACH ROW EXECUTE FUNCTION slow()`)
			stop := e.flood(1000, "support-bot")
			time.Sleep(3 * time.Second)
			if name == "accepted here" {
				go func() {
					if resp, err := http.DefaultClient.Do(form); err == nil {
						_ = resp.Body.Close()
					}
				}()
			} else if res := e.cmd(jws, "patch", "submit", "--config", e.config); !strings.Contains(res, `"accepted"`) {
				t.Fatal(res)
			}
			<-ci.ended
			stop()
			eventually(t, 10*time.Second, "a stop record", func() bool { return len(e.stops()) == 1 })
			if s := e.stops()[0]; s.MS > limit.Milliseconds() {
				t.Errorf("stopped after %d ms", s.MS)
			} else {
				t.Logf("stopped after %d ms", s.MS)
			}
			if n := strings.Count(e.log.String(), "rule set refresh failed"); n > 0 {
				t.Errorf("%d refreshes failed", n)
			}
		})
	}
}
