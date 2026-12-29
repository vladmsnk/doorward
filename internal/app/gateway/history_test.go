package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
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

func TestExcerpt(t *testing.T) {
	filler := strings.Repeat("ж", 1000)
	long := "START" + filler + "ACC-7 is gold" + filler + "ACC-9 is stolen" + filler
	for name, c := range map[string]struct {
		text      string
		values    []string
		has, hasn []string
	}{
		"short is whole":             {"all of it", nil, []string{"all of it"}, []string{"[cut]"}},
		"the place of a value":       {long, []string{"ACC-7"}, []string{"START", "ACC-7 is gold", "[cut]"}, []string{"stolen"}},
		"nothing found":              {long, []string{"ACC-8"}, []string{"START", "[cut]"}, []string{"gold", "stolen"}},
		"a value that is everywhere": {strings.Repeat("abc", 5000), []string{"abc"}, []string{"abc", "[cut]"}, nil},
	} {
		got := excerpt(c.text, c.values)
		if !utf8.ValidString(got) || len(got) > shownAnswer+maxExcerpts*len(cutMark)+len(cutMark) {
			t.Errorf("%s: %d bytes, valid %v", name, len(got), utf8.ValidString(got))
		}
		for _, s := range c.has {
			if !strings.Contains(got, s) {
				t.Errorf("%s: no %q", name, s)
			}
		}
		for _, s := range c.hasn {
			if strings.Contains(got, s) {
				t.Errorf("%s: %q is there", name, s)
			}
		}
	}
}

func TestTheNewestAnswersGoFirst(t *testing.T) {
	var past []pastCall
	for i := range 10 {
		past = append(past, pastCall{EarlierCall: EarlierCall{Op: fmt.Sprint(i), Answer: strings.Repeat("a", 790)}})
	}
	got, room := withAnswers(past, nil), 0
	for _, c := range got {
		room += len(c.Answer)
	}
	if len(got) != 10 || room > shownAllAnswers || got[9].Answer == "" || got[0].Answer != "" || got[0].Op != "0" {
		t.Fatalf("%d calls, %d bytes", len(got), room)
	}
}

func TestValuesIn(t *testing.T) {
	v, err := canonical.Parse([]byte(`{"id":"ACC-7","n":[1234,5],"deep":{"who":"anna","again":"ACC-7"},"yes":true,"none":null,"s":"ab"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(valuesIn(v), " "); got != "ACC-7 1234 anna" || valuesIn(nil) != nil {
		t.Fatalf("%q", got)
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
