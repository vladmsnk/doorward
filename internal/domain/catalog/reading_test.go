package catalog

import (
	"errors"
	"testing"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

func args(t *testing.T, s string) *canonical.Value {
	t.Helper()
	v, err := canonical.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var (
	issue  = Confirmation{Op: "issue_write", Tier: Write, Reading: Reading{ObjectArgs: []string{"owner", "repo"}, OpArg: "method", Variants: map[string]string{"create": Write, "delete": Critical}}}
	commit = Confirmation{Op: "commit", Tier: Write, Reading: Reading{ObjectArgs: []string{"owner", "repo", "branch"}}}
	scale  = Confirmation{Op: "scale", Tier: Write, Reading: Reading{ObjectArgs: []string{"target.namespace?", "target.kind"}}}
	query  = Confirmation{Op: "query", Tier: Critical, Reading: Reading{Text: &Text{Arg: "sql", As: TextSQL}, Variants: map[string]string{"select": Read}}}
)

func TestCallsNotRead(t *testing.T) {
	readers := map[string]TextReader{TextSQL: func(s string) ([]Found, error) {
		switch s {
		case "bad":
			return nil, errors.New("bad")
		case "none":
			return nil, nil
		}
		return []Found{{Variant: "select", Object: []string{"public", "a"}}, {Variant: s, Object: []string{"public", s}}}, nil
	}}
	for _, x := range []struct {
		name, args string
		c          Confirmation
		why        string
	}{
		{"no method", `{"owner":"shop","repo":"web"}`, issue, NotRead},
		{"unlisted method", `{"owner":"shop","repo":"web","method":"merge"}`, issue, NotRead},
		{"method in another case", `{"owner":"shop","repo":"web","method":"Create"}`, issue, NotRead},
		{"method is a list", `{"owner":"shop","repo":"web","method":["create"]}`, issue, NotRead},
		{"method given twice by case", `{"owner":"shop","repo":"web","method":"create","Method":"delete"}`, issue, NotRead},
		{"no owner", `{"repo":"web","method":"create"}`, issue, ObjectInvalid},
		{"empty owner", `{"owner":"","repo":"web","method":"create"}`, issue, ObjectInvalid},
		{"owner is null", `{"owner":null,"repo":"web","method":"create"}`, issue, ObjectInvalid},
		{"repo given twice by case", `{"owner":"shop","repo":"web","Repo":"billing","method":"create"}`, issue, ObjectInvalid},
		{"owner carries a path", `{"owner":"shop/billing","repo":"web","method":"create"}`, issue, ObjectInvalid},
		{"owner carries a query", `{"owner":"shop?x=","repo":"web","method":"create"}`, issue, ObjectInvalid},
		{"escaped slash", `{"owner":"shop%2fx","repo":"web","method":"create"}`, issue, ObjectInvalid},
		{"climbing", `{"owner":"..","repo":"web","method":"create"}`, issue, ObjectInvalid},
		{"climbing inside a path", `{"owner":"shop","repo":"web","branch":"x/../main"}`, commit, ObjectInvalid},
		{"trailing slash", `{"owner":"shop","repo":"web","branch":"main/"}`, commit, ObjectInvalid},
		{"space around", `{"owner":"shop","repo":"web ","method":"create"}`, issue, ObjectInvalid},
		{"a star", `{"owner":"shop","repo":"*","method":"create"}`, issue, ObjectInvalid},
		{"the mark for unsaid", `{"target":{"namespace":"-","kind":"Pod"}}`, scale, ObjectInvalid},
		{"nested, required one missing", `{"target":{"namespace":"staging"}}`, scale, ObjectInvalid},
		{"nested, parent is text", `{"target":"x"}`, scale, ObjectInvalid},
		{"nested, parent twice by case", `{"target":{"kind":"Pod"},"Target":{}}`, scale, ObjectInvalid},
		{"no text", `{}`, query, NotRead},
		{"text is a list", `{"sql":["x"]}`, query, NotRead},
		{"text not read", `{"sql":"bad"}`, query, NotRead},
		{"text with nothing", `{"sql":"none"}`, query, NotRead},
		{"text does something unlisted", `{"sql":"delete"}`, query, NotRead},
		{"no reader", `{"yaml":"x"}`, Confirmation{Op: "apply", Tier: Write, Reading: Reading{Text: &Text{Arg: "yaml", As: TextKubernetes}}}, NotRead},
		{"arguments are a list", `[]`, issue, NotRead},
	} {
		if got, why := x.c.Read(args(t, x.args), Sources{Texts: readers}); why != x.why || got != nil {
			t.Errorf("%s: %v %q, want %q", x.name, got, why, x.why)
		}
	}
}

func TestCallsRead(t *testing.T) {
	for _, x := range []struct {
		args string
		c    Confirmation
		want Target
	}{
		{`{"owner":"shop","repo":"web","method":"delete"}`, issue, Target{Op: "issue_write:delete", Tool: "issue_write", Tier: Critical, Object: "shop/web", HasObject: true, Built: true}},
		{`{"owner":"shop","repo":7,"branch":"feature/x"}`, commit, Target{Op: "commit", Tool: "commit", Tier: Write, Object: "shop/7/feature/x", HasObject: true, Built: true}},
		{`{"target":{"kind":"Pod"}}`, scale, Target{Op: "scale", Tool: "scale", Tier: Write, Object: "-/Pod", HasObject: true, Built: true}},
	} {
		got, why := x.c.Read(args(t, x.args), Sources{})
		if why != "" || len(got) != 1 || got[0] != x.want {
			t.Errorf("%s: %+v %q", x.args, got, why)
		}
	}
}

func TestUnusableReadings(t *testing.T) {
	for name, c := range map[string]Confirmation{
		"two ways to an object":    {ObjectArg: "a", Reading: Reading{ObjectArgs: []string{"b"}}},
		"a text and arguments":     {Reading: Reading{ObjectArgs: []string{"b"}, Text: &Text{Arg: "x", As: TextKubernetes}}},
		"op_arg without variants":  {Reading: Reading{OpArg: "method"}},
		"variants without op_arg":  {Reading: Reading{Variants: map[string]string{"a": Read}}},
		"sql without variants":     {Reading: Reading{Text: &Text{Arg: "x", As: TextSQL}}},
		"a text and op_arg":        {Reading: Reading{OpArg: "m", Variants: map[string]string{"a": Read}, Text: &Text{Arg: "x", As: TextKubernetes}}},
		"unknown reader":           {Reading: Reading{Text: &Text{Arg: "x", As: "graphql"}}},
		"text without an argument": {Reading: Reading{Text: &Text{As: TextKubernetes}}},
		"variant of unknown tier":  {Reading: Reading{OpArg: "m", Variants: map[string]string{"a": "safe"}}},
		"unnamed variant":          {Reading: Reading{OpArg: "m", Variants: map[string]string{"": Read}}},
		"unnamed argument":         {Reading: Reading{ObjectArgs: []string{"?"}}},
		"argument named twice":     {Reading: Reading{ObjectArgs: []string{"a", "a"}}},
	} {
		if c.Valid() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
