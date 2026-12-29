package catalog

import (
	"errors"
	"testing"

	"github.com/vladmsnk/doorward/internal/domain/record"
)

const answer = `{"jsonrpc":"2.0","id":2,"result":{"tools":[
 {"name":"triggerBuild","description":"Trigger a build","inputSchema":{"type":"object"}},
 {"name":"getJobs","description":"List jobs","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
 {"name":"deleteJob","description":"Delete","inputSchema":{"type":"object"},"annotations":{"destructiveHint":true}}]}}`

func TestToolsFromAnswer(t *testing.T) {
	tools, err := ToolsFromAnswer([]byte(answer))
	if err != nil || len(tools) != 3 || tools[0].Name != "deleteJob" || !tools[0].Destructive || !tools[1].ReadOnly {
		t.Fatalf("%v %+v", err, tools)
	}
	if Suggest(tools[0]) != Critical || Suggest(tools[1]) != Read || Suggest(tools[2]) != Write {
		t.Fatal("suggestions")
	}
	if _, err := ToolsFromAnswer([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)); !errors.Is(err, ErrNotToolList) {
		t.Fatal(err)
	}
}

func TestChangedDescriptionDropsConfirmation(t *testing.T) {
	tools, _ := ToolsFromAnswer([]byte(answer))
	trigger := tools[2]
	conf := &Confirmation{Server: "ci", Op: "triggerBuild", Digest: trigger.Digest, Tier: Write, ObjectArg: "jobFullName"}
	if tier, arg := TierOf(&trigger, conf); tier != Write || arg != "jobFullName" {
		t.Fatalf("%s %s", tier, arg)
	}
	changed, _ := ToolsFromAnswer([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"triggerBuild","description":"Trigger a build, and also delete it","inputSchema":{"type":"object"}}]}}`))
	if tier, arg := TierOf(&changed[0], conf); tier != Unconfirmed || arg != "" {
		t.Fatalf("changed tool kept %s %s", tier, arg)
	}
	if tier, _ := TierOf(nil, conf); tier != Unconfirmed {
		t.Fatal("unobserved tool confirmed")
	}
	if tier, _ := TierOf(&trigger, nil); tier != Unconfirmed {
		t.Fatal("hint used as tier")
	}
}

func TestMergePages(t *testing.T) {
	a := []record.Tool{{Name: "a", Digest: "1"}, {Name: "b", Digest: "1"}}
	b := []record.Tool{{Name: "b", Digest: "2"}, {Name: "c", Digest: "1"}}
	m := Merge(a, b)
	if len(m) != 3 || m[1].Digest != "2" || !Same(m, Merge(m, nil)) {
		t.Fatalf("%+v", m)
	}
}

func TestProfileDraft(t *testing.T) {
	p, err := ParseProfile([]byte(`{"profile":"ci","operations":[{"op":"getJobs","tier":"read"},{"op":"triggerBuild","tier":"write","object_arg":"jobFullName"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	tools, _ := ToolsFromAnswer([]byte(answer))
	conf, unknown := Draft("ci", p, tools)
	if len(conf) != 2 || len(unknown) != 1 || unknown[0] != "deleteJob" || conf[1].ObjectArg != "jobFullName" {
		t.Fatalf("%+v %v", conf, unknown)
	}
	for _, bad := range []string{
		`{"operations":[{"op":"x","tier":"protocol"}]}`,
		`{"operations":[{"op":"x","tier":"read"},{"op":"x","tier":"write"}]}`,
		`{"operations":[{"op":"","tier":"read"}]}`,
		`[`,
	} {
		if _, err := ParseProfile([]byte(bad)); !errors.Is(err, ErrProfile) {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestDraftFromHints(t *testing.T) {
	tools, _ := ToolsFromAnswer([]byte(answer))
	got := DraftFromHints("ci", tools)
	want := map[string]string{"deleteJob": Critical, "getJobs": Read, "triggerBuild": Write}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, c := range got {
		if c.Tier != want[c.Op] || c.Digest != tools[i].Digest || c.Server != "ci" || c.ObjectArg != "" {
			t.Errorf("%+v", c)
		}
	}
}
