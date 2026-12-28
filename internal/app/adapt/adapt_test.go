package adapt

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/policy"
)

const list = `{"tools":[
	{"name":"get_page","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"id":{"type":"string"}}}},
	{"name":"delete_page","inputSchema":{"type":"object","properties":{"id":{"type":"string"}}}}]}`

// wiki answers for pages p1 in the space hr and p2 in the space eng.
type wiki struct {
	mu     sync.Mutex
	called []string
}

func (w *wiki) Text(_ context.Context, tool string, args any) ([]byte, string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.called = append(w.called, tool)
	b, _ := json.Marshal(args)
	switch {
	case strings.Contains(string(b), "p1"):
		return []byte(`{"space":"hr"}`), "", nil
	case strings.Contains(string(b), "p2"):
		return []byte(`{"space":"eng"}`), "", nil
	}
	return nil, "page not found", nil
}

// scripted answers each kind of question with the next of its answers.
type scripted struct {
	survey, describe, rules, cases []string
	asked                          map[string][]string
	mu                             sync.Mutex
	// mute gets no answer to a question that holds it.
	mute string
}

func (m *scripted) Answer(_ context.Context, system string, turns []string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mute != "" && strings.Contains(turns[0], m.mute) {
		return "", errors.New("no answer")
	}
	if m.asked == nil {
		m.asked = map[string][]string{}
	}
	kind, queue := "", (*[]string)(nil)
	switch system {
	case surveySystem:
		kind, queue = "survey", &m.survey
	case describeSystem:
		kind, queue = "describe", &m.describe
	case rulesSystem:
		kind, queue = "rules", &m.rules
	case casesSystem:
		kind, queue = "cases", &m.cases
	}
	m.asked[kind] = append(m.asked[kind], turns[len(turns)-1])
	if len(*queue) == 0 {
		return "", errors.New("asked once too often: " + kind)
	}
	next := (*queue)[0]
	*queue = (*queue)[1:]
	return next, nil
}

const (
	where     = `{"space":{"tool":"get_page","arg":"id","take":"space","absent":"not found"}}`
	surveyed  = `{"scheme":"space/page","lookups":` + where + `,"facts":"spaces hr and eng","agents":["bot"]}`
	operation = `{"op":"%s","tier":"%t","object_args":["@space:id","id"],"lookups":` + where + `}`
	twoCases  = `{"cases":[{"agent":"bot","person":"anna","tool":"get_page","args":{"id":"p2"},"expect":"allow","why":"reads eng"},
		{"agent":"bot","person":"anna","tool":"get_page","args":{"id":"p1"},"expect":"deny","why":"hr is closed"}]}`
	narrow = `{"rules":[{"agent":"bot","people":["anna"],"ops":["get_page"],"objects":["eng/*"],"effect":"allow"}],"open":["who deletes?"]}`
	wide   = `{"rules":[{"agent":"bot","people":["anna"],"ops":["get_page"],"objects":["*"],"effect":"allow"}]}`
)

func operations(getTier, deleteTier string) string {
	one := func(op, tier string) string { return strings.NewReplacer("%s", op, "%t", tier).Replace(operation) }
	return `{"operations":[` + one("get_page", getTier) + "," + one("delete_page", deleteTier) + `]}`
}

func input(t *testing.T) Input {
	t.Helper()
	tools, err := catalog.DescribedFrom([]byte(list))
	if err != nil {
		t.Fatal(err)
	}
	return Input{Name: "wiki", Tools: tools, Policy: "bot reads eng for anna"}
}

func TestDraftIsCorrectedUntilItHolds(t *testing.T) {
	w := &wiki{}
	m := &scripted{
		survey: []string{`{"try":[{"tool":"get_page","args":{"id":"p1"}},{"tool":"delete_page","args":{"id":"p1"}}]}`,
			strings.Replace(surveyed, "not found", "404", 1), surveyed},
		describe: []string{strings.Replace(operations("read", "critical"), `"op":"delete_page"`, `"op":"drop_page"`, 1), operations("read", "critical")},
		cases:    []string{twoCases},
		rules:    []string{strings.Replace(narrow, "eng/*", "eng", 1), wide, narrow},
	}
	d, err := (&Agent{Model: m, Server: w}).Draft(context.Background(), input(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Rules) != 1 || d.Rules[0].Objects[0] != "eng/*" || d.Rules[0].Server != "wiki" || d.Passed != 2 || len(d.Failed) != 0 || len(d.Open) != 1 {
		t.Fatalf("%+v", d)
	}
	for _, called := range w.called {
		if called != "get_page" {
			t.Errorf("the agent called %s", called)
		}
	}
	for kind, words := range map[string][]string{"survey": {"read-only", "does not exist"}, "describe": {"no such tool"}, "rules": {"can match", "hr is closed"}} {
		if said := strings.Join(m.asked[kind], "\n"); !strings.Contains(said, words[0]) || !strings.Contains(said, words[len(words)-1]) {
			t.Errorf("%s was not told what is wrong: %s", kind, said)
		}
	}
}

func TestDraftThatStaysWrong(t *testing.T) {
	bad := operations("safe", "safe")
	for name, m := range map[string]*scripted{
		"no JSON":                           {survey: []string{"I think", "still"}},
		"a member nobody has":               {survey: []string{`{"scheme":"x","allow_all":true}`, `{"scheme":"x","allow_all":true}`}},
		"an agent the policy does not know": {survey: slicesOf(strings.Replace(surveyed, `["bot"]`, `["root"]`, 1), 9)},
		"an unknown tier":                   {survey: []string{surveyed}, describe: []string{bad, bad, bad, bad}},
		"an allow for all": {survey: []string{surveyed}, describe: []string{operations("read", "critical"), operations("read", "critical")}, cases: []string{twoCases},
			rules: slicesOf(strings.Replace(wide, `"bot"`, `"*"`, 1), 6)},
	} {
		if _, err := (&Agent{Model: m, Server: &wiki{}}).Draft(context.Background(), input(t)); !errors.Is(err, ErrModel) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAToolDescribedWronglyStaysClosed(t *testing.T) {
	m := &scripted{survey: []string{surveyed}, describe: slicesOf(operations("read", "safe"), 4), cases: []string{twoCases}, rules: []string{narrow}}
	d, err := (&Agent{Model: m, Server: &wiki{}}).Draft(context.Background(), input(t))
	if err != nil || len(d.Profile.Operations) != 1 || !strings.Contains(strings.Join(d.Doubts, "\n"), "delete_page: the model gave no usable description") {
		t.Fatalf("%v %+v", err, d)
	}
}

func TestAnOperationOfAnotherFormIsToldApart(t *testing.T) {
	odd := strings.Replace(operations("read", "critical"), `"tier":"critical"`, `"tier":"critical","variants":["a"]`, 1)
	m := &scripted{survey: []string{surveyed}, describe: []string{odd, operations("read", "critical")}, cases: []string{twoCases}, rules: []string{narrow}}
	d, err := (&Agent{Model: m, Server: &wiki{}}).Draft(context.Background(), input(t))
	if err != nil || len(d.Profile.Operations) != 2 || !strings.Contains(m.asked["describe"][1], "delete_page") {
		t.Fatalf("%v %+v", err, m.asked["describe"])
	}
}

func TestOneAgentWithoutAnAnswerKeepsTheOthers(t *testing.T) {
	two := strings.Replace(surveyed, `["bot"]`, `["bot","eng"]`, 1)
	m := &scripted{survey: []string{two}, describe: slicesOf(operations("read", "critical"), 2), cases: []string{twoCases}, rules: []string{narrow}, mute: `"agent":"eng"`}
	d, err := (&Agent{Model: m, Server: &wiki{}}).Draft(context.Background(), input(t))
	if err != nil || len(d.Rules) != 1 || !strings.Contains(strings.Join(d.Doubts, "\n"), "eng: no rules were drafted, so everything stays closed to it") {
		t.Errorf("%v %+v", err, d)
	}
}

func slicesOf(s string, n int) []string {
	var out []string
	for range n {
		out = append(out, s)
	}
	return out
}

func TestDisagreementIsLeftToThePerson(t *testing.T) {
	m := &scripted{survey: []string{surveyed}, describe: []string{operations("read", "critical"), operations("read", "critical")}, cases: []string{twoCases}, rules: slicesOf(wide, 6)}
	d, err := (&Agent{Model: m, Server: &wiki{}}).Draft(context.Background(), input(t))
	if err != nil || len(d.Failed) != 1 || d.Failed[0].Expect != policy.Deny {
		t.Fatalf("%v %+v", err, d.Failed)
	}
}

func TestKnownOperationsAreKept(t *testing.T) {
	in := input(t)
	in.Known = catalog.Profile{Operations: []catalog.ProfileOp{{Op: "get_page", Tier: catalog.Critical}, {Op: "gone", Tier: catalog.Read}}}
	one := strings.NewReplacer("%s", "delete_page", "%t", "critical").Replace(`{"operations":[` + operation + `]}`)
	m := &scripted{survey: []string{surveyed}, describe: []string{one, one}, cases: []string{`{"cases":[]}`},
		rules: []string{`{"rules":[{"agent":"bot","people":["anna"],"ops":["get_page"],"effect":"allow"}]}`}}
	d, err := (&Agent{Model: m, Server: &wiki{}}).Draft(context.Background(), in)
	if err != nil || len(d.Profile.Operations) != 2 || d.Profile.Operations[0].Tier != catalog.Critical {
		t.Fatalf("%v %+v", err, d.Profile)
	}
}

func TestADescriptionThatRefusesGrantedCallsIsReadAgain(t *testing.T) {
	refusing := strings.Replace(operations("read", "critical"), `"tier":"read",`, `"tier":"read","refuse":["id"],`, 1)
	alone := func(tier, more string) string {
		return `{"operations":[` + strings.NewReplacer("%s", "get_page", "%t", tier, `"object_args"`, more+`"object_args"`).Replace(operation) + `]}`
	}
	for name, x := range map[string]struct {
		again   []string
		refuses bool
	}{
		"better":             {[]string{alone("read", "")}, false},
		"no better":          {[]string{alone("critical", `"refuse":["id"],`)}, true},
		"with errors":        {[]string{alone("safe", "")}, true},
		"of other tools too": {[]string{operations("read", "critical")}, true},
		"no JSON":            {[]string{"it is right", "it is"}, true},
	} {
		m := &scripted{survey: []string{surveyed}, describe: append([]string{refusing}, x.again...), cases: []string{twoCases}, rules: slicesOf(narrow, 6)}
		d, err := (&Agent{Model: m, Server: &wiki{}}).Draft(context.Background(), input(t))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := d.Profile.Operations[0]
		if (len(got.Refuse) > 0) != x.refuses || got.Tier != catalog.Read || strings.Contains(strings.Join(d.Doubts, "\n"), "cannot be read") != x.refuses {
			t.Errorf("%s: %+v %q", name, got, d.Doubts)
		}
	}
}
