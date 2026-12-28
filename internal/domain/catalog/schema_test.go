package catalog

import (
	"strings"
	"testing"
)

func described(t *testing.T) map[string]Described {
	t.Helper()
	list, err := DescribedFrom([]byte(`{"tools":[
		{"name":"save","annotations":{"readOnlyHint":false},"inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["create","delete"]},
			"folder":{"type":"string"},"page":{"type":"object","properties":{"id":{"type":"string"}}},"rows":{"type":"array","items":{"type":"object","properties":{"source":{"type":"string"}}}},"open":{"type":"object"}}}},
		{"name":"get","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"id":{"type":"string"}}}},
		{"name":"ping","inputSchema":{}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Described{}
	for _, d := range list {
		out[d.Name] = d
	}
	return out
}

func TestCompareFindsWhatIsWrong(t *testing.T) {
	both := map[string]string{"create": Write, "delete": Critical}
	where := map[string]Lookup{"folder": {Tool: "get", Arg: "id", Take: "folder"}}
	for _, x := range []struct {
		name  string
		op    ProfileOp
		wrong string
	}{
		{"no such tool", ProfileOp{Op: "drop", Tier: Read}, "no such tool"},
		{"no such tier", ProfileOp{Op: "get", Tier: "safe", ObjectArg: "id"}, "tier"},
		{"no such argument", ProfileOp{Op: "get", Tier: Read, ObjectArg: "uid"}, `no argument "uid"; there are: id`},
		{"no such nested argument", ProfileOp{Op: "save", Tier: Write, Reading: Reading{OpArg: "operation", Variants: both, ObjectArgs: []string{"page.uid"}}}, `no argument "uid"`},
		{"no such member of the elements", ProfileOp{Op: "save", Tier: Write, Reading: Reading{OpArg: "operation", Variants: both, AlsoObjects: [][]string{{"rows[].from"}}}}, `no argument "from"`},
		{"no such refused argument", ProfileOp{Op: "get", Tier: Read, ObjectArg: "id", Reading: Reading{Refuse: []string{"x"}}}, `no argument "x"`},
		{"a verb nobody reads", ProfileOp{Op: "save", Tier: Critical}, "set op_arg"},
		{"a value left out", ProfileOp{Op: "save", Tier: Write, Reading: Reading{OpArg: "operation", Variants: map[string]string{"create": Write}}}, `leave out "delete"`},
		{"a value too many", ProfileOp{Op: "save", Tier: Write, Reading: Reading{OpArg: "operation", Variants: map[string]string{"create": Write, "delete": Critical, "wipe": Read}}}, `"wipe" is no value`},
		{"a lookup that changes things", ProfileOp{Op: "get", Tier: Read, Reading: Reading{ObjectArgs: []string{"@f:id"}, Lookups: map[string]Lookup{"f": {Tool: "save", Arg: "folder", Take: "a"}}}}, "read-only"},
		{"a lookup with an unknown argument", ProfileOp{Op: "save", Tier: Write, Reading: Reading{OpArg: "operation", Variants: both, ObjectArgs: []string{"@f:page.id"}, Lookups: map[string]Lookup{"f": {Tool: "get", Arg: "uid", Take: "a"}}}}, `get has no argument "uid"`},
		{"readings that contradict", ProfileOp{Op: "get", Tier: Read, ObjectArg: "id", Reading: Reading{ObjectArgs: []string{"id"}}}, "exclude each other"},
	} {
		if got := strings.Join(x.op.Compare(described(t)).Errors, "\n"); !strings.Contains(got, x.wrong) {
			t.Errorf("%s: %q", x.name, got)
		}
	}
	good := ProfileOp{Op: "save", Tier: Critical, Reading: Reading{OpArg: "operation", Variants: both, ObjectArgs: []string{"folder?", "page.id?"},
		AlsoObjects: [][]string{{"@folder:page.id", "page.id"}, {"=source", "rows[].source"}, {"open.anything"}}, Lookups: where}}
	if f := good.Compare(described(t)); len(f.Errors)+len(f.Doubts) > 0 {
		t.Errorf("a right description: %+v", f)
	}
}

func TestCompareDoubts(t *testing.T) {
	tools := described(t)
	for _, x := range []struct {
		name string
		op   ProfileOp
		want string
	}{
		{"calls a tool harmless that the server does not", ProfileOp{Op: "ping", Tier: Read}, "read-only"},
		{"a name nobody reads", ProfileOp{Op: "save", Tier: Critical, Reading: Reading{OpArg: "operation", Variants: map[string]string{"create": Write, "delete": Critical}}}, "folder"},
	} {
		if got := strings.Join(x.op.Compare(tools).Doubts, "\n"); !strings.Contains(got, x.want) {
			t.Errorf("%s: %q", x.name, got)
		}
	}
}

func TestFits(t *testing.T) {
	for _, x := range []struct {
		pattern string
		shape   []string
		want    bool
	}{
		{"folder/ops/*", []string{"folder", "*", "page", "*"}, true},
		{"folder/ops", []string{"folder", "*", "page", "*"}, false},
		{"source/a", []string{"folder", "*"}, false},
		{"*/a", []string{"folder", "*"}, true},
		{"a/b/c", []string{"*", "*"}, true},
		{"folder/a/b", []string{"folder"}, false},
	} {
		if Fits(x.pattern, x.shape) != x.want {
			t.Errorf("%s on %v", x.pattern, x.shape)
		}
	}
}
