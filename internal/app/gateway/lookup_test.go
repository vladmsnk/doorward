package gateway

import (
	"context"
	"errors"
	"testing"

	"github.com/vladmsnk/doorward/internal/app/lookup"
	domcat "github.com/vladmsnk/doorward/internal/domain/catalog"
	"github.com/vladmsnk/doorward/internal/domain/policy"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

type telling struct {
	answer, refused string
	err             error
	asked           []map[string]string
}

func (a *telling) Ask(_ context.Context, server, tool string, args map[string]string) ([]byte, string, error) {
	a.asked = append(a.asked, map[string]string{"server": server, "tool": tool, "job": args["job"], "view": args["view"]})
	return []byte(a.answer), a.refused, a.err
}

// located grants builds in the folder "ops" and has the folder of a job
// looked up with getJobs.
func located(t *testing.T, a lookup.Asker, tier string) fixture {
	t.Helper()
	f := setup(t, trusting{})
	f.state.Modes["ci"] = policy.Enforce
	c := f.state.Confirmations["ci\x00triggerBuild"]
	c.ObjectArg = ""
	c.Reading = domcat.Reading{ObjectArgs: []string{"@folder:jobFullName", "jobFullName"},
		Lookups: map[string]domcat.Lookup{"folder": {Tool: "getJobs", Arg: "job", With: map[string]string{"view": "all"}, Take: "folder.name", Absent: "not found"}}}
	f.state.Confirmations["ci\x00triggerBuild"] = c
	f.state.Confirmations["ci\x00getJobs"] = domcat.Confirmation{Server: "ci", Op: "getJobs", Digest: f.g.cat.Tool("ci", "getJobs").Digest, Tier: tier}
	f.state.Rules[0].Rule.Objects = []string{"ops/*"}
	if a != nil {
		f.g.LookUpWith(a)
	}
	return f
}

func TestObjectLookedUpAtTheServer(t *testing.T) {
	for _, x := range []struct {
		name, job, tier string
		asker           lookup.Asker
		reason          string
	}{
		{"in the folder", "web", domcat.Read, &telling{answer: `{"folder":{"name":"ops"}}`}, policy.ReasonAllowed},
		{"in another folder", "web", domcat.Read, &telling{answer: `{"folder":{"name":"fin"}}`}, policy.ReasonNotAllowed},
		{"nobody to ask", "web", domcat.Read, nil, policy.ReasonObjectBad},
		{"the lookup would change something", "web", domcat.Write, &telling{answer: `{"folder":{"name":"ops"}}`}, policy.ReasonObjectBad},
		{"no answer", "web", domcat.Read, &telling{err: errors.New("down")}, policy.ReasonObjectBad},
		{"the server refuses", "web", domcat.Read, &telling{refused: "forbidden"}, policy.ReasonObjectBad},
		{"no such job", "web", domcat.Read, &telling{refused: "job not found"}, policy.ReasonObjectBad},
		{"the answer is no JSON", "web", domcat.Read, &telling{answer: "ops"}, policy.ReasonObjectBad},
		{"the answer has no folder", "web", domcat.Read, &telling{answer: `{"folder":{}}`}, policy.ReasonObjectBad},
		{"the answer names two folders", "web", domcat.Read, &telling{answer: `{"folder":{"name":"ops","Name":"fin"}}`}, policy.ReasonObjectBad},
	} {
		f := located(t, x.asker, x.tier)
		v := f.ask(x.job, "")
		if d := lastDecision(t, f.store); d.Reason != x.reason || v.Forward != (x.reason == policy.ReasonAllowed) {
			t.Errorf("%s: %+v", x.name, d)
		}
		if a, ok := x.asker.(*telling); ok && x.tier == domcat.Read && (len(a.asked) != 1 || a.asked[0]["tool"] != "getJobs" || a.asked[0]["view"] != "all") {
			t.Errorf("%s: asked %+v", x.name, a.asked)
		}
	}
}

func TestLookupIsNotMadeForAStranger(t *testing.T) {
	a := &telling{answer: `{"folder":{"name":"ops"}}`}
	f := located(t, a, domcat.Read)
	f.g.verifier = fakeVerifier{}
	v := f.g.Decide(context.Background(), Request{Server: "ci", HTTPMethod: "POST", Body: []byte(build("web")), Authorization: "Bearer nonsense"})
	if d := lastDecision(t, f.store); v.Forward || d.Reason != record.ReasonUnauthenticated || len(a.asked) != 0 {
		t.Errorf("%+v, asked %+v", d, a.asked)
	}
}

// A name that holds the text for "no such thing" must not pass for one:
// servers repeat the name in other refusals too.
func TestAbsentTextInTheNameItself(t *testing.T) {
	f := located(t, &telling{refused: `no access to "x not found"`}, domcat.Read)
	c := f.state.Confirmations["ci\x00triggerBuild"]
	c.ObjectArgs, c.AlsoObjects = []string{"=ops", "=new"}, [][]string{{"@folder:jobFullName", "jobFullName"}}
	f.state.Confirmations["ci\x00triggerBuild"] = c
	if f.ask("x not found", "").Forward {
		t.Error("an object nobody could look up counted as one that does not exist")
	}
}
