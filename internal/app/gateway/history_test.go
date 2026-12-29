package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/domain/policy"
)

func result(text string) []byte {
	b, _ := json.Marshal(text)
	return []byte(`{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":` + string(b) + `}]}}`)
}

func TestReviewSeesAnswersOnlyWhenTold(t *testing.T) {
	for _, on := range []bool{false, true} {
		a := &answering{verdict: policy.VerdictPass}
		f := reviewed(t, a, "deny")
		f.g.review.Answers = on
		first := f.ask("run-tests", "one")
		f.g.Answered(first, result("the job is called run-tests"))
		f.ask("run-tests", "one")
		f.ask("run-tests", "two")
		q := a.asked[1]
		if q.Answers != on || (q.Today == "2026-11-26") != on || len(q.Earlier) != 1 {
			t.Fatalf("answers %v: %+v", on, q)
		}
		if e := q.Earlier[0]; (e.Answer == "the job is called run-tests") != on || (e.Args == `{"jobFullName":"run-tests"}`) != on {
			t.Errorf("answers %v: %+v", on, e)
		}
		if len(a.asked[2].Earlier) != 0 {
			t.Errorf("another task's calls were shown: %+v", a.asked[2].Earlier)
		}
		if first.KeepsAnswer() != on {
			t.Errorf("KeepsAnswer is %v", first.KeepsAnswer())
		}
	}
}

func TestARefusedCallKeepsNoAnswer(t *testing.T) {
	a := &answering{verdict: policy.VerdictPass}
	f := reviewed(t, a, "deny")
	f.g.review.Answers = true
	refused := f.ask("deploy-prod", "one")
	f.g.Answered(refused, result("deployed"))
	f.ask("run-tests", "one")
	if e := a.asked[0].Earlier; refused.KeepsAnswer() || len(e) != 1 || e[0].Answer != "" || e[0].Effect != policy.Deny {
		t.Fatalf("%+v", e)
	}
}

func TestHistoryIsBounded(t *testing.T) {
	var h history
	big := strings.Repeat("x", keptAnswer)
	for i := range 6000 {
		key, attempt := fmt.Sprint(i%1500), fmt.Sprint(i)
		h.add(key, t0, pastCall{attempt: attempt})
		h.answered(key, attempt, big, t0)
		if h.size > keptBytes || len(h.calls) > keptAgents {
			t.Fatalf("%d bytes of %d agents", h.size, len(h.calls))
		}
	}
	for i := range 3 * keptCalls {
		h.add("one", t0, pastCall{attempt: fmt.Sprint(i)})
	}
	if n := len(h.of("one", t0)); n != keptCalls {
		t.Fatalf("%d calls", n)
	}
	h.answered("one", "0", big, t0)
	h.answered("nobody", "0", big, t0)
	if h.of("one", t0.Add(keptFor+time.Second)) != nil {
		t.Fatal("old calls are shown")
	}
	h.sweep(t0.Add(keptFor + time.Second))
	if h.size != 0 || len(h.calls) != 0 {
		t.Fatalf("%d bytes of %d agents after a sweep", h.size, len(h.calls))
	}
}

func TestLateAnswerAfterTheTaskWasForgotten(t *testing.T) {
	a := &answering{verdict: policy.VerdictPass}
	f := reviewed(t, a, "deny")
	f.g.review.Answers = true
	v := f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(build("run-tests")), Authorization: tok("deploy-bot")})
	clear(f.g.earlier.calls)
	f.g.Answered(v, result("late"))
	if len(f.g.earlier.calls) != 0 {
		t.Fatal("a late answer brought the task back")
	}
}

func TestTooLongArgumentsAreClippedOnlyAmongEarlierCalls(t *testing.T) {
	a := &answering{verdict: policy.VerdictPass}
	f := reviewed(t, a, "deny")
	f.g.review.Answers = true
	long := strings.Replace(build("run-tests"), `"arguments":{`, `"arguments":{"note":"`+strings.Repeat("a", maxArgs)+`",`, 1)
	if f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(long), Authorization: tok("deploy-bot"), Task: "one"}).Forward || len(a.asked) != 0 {
		t.Fatal("a call the model cannot see whole was put to it or went through")
	}
	f.ask("run-tests", "one")
	if e := a.asked[0].Earlier; len(e) != 1 || e[0].Effect != policy.Deny || e[0].Args == "" || len(e[0].Args) > shownArgs+len(" [cut]") {
		t.Fatalf("%+v", e)
	}
}
