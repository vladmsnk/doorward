package catalog

import (
	"fmt"
	"slices"
	"testing"
)

func TestPlaceDoesNotBelieveTheCaller(t *testing.T) {
	where := map[string]Lookup{"folder": {Tool: "get", Arg: "uid", Take: "folder", Absent: "not found"}}
	get := ProfileOp{Op: "get", Tier: Read, Reading: Reading{ObjectArgs: []string{"=folder", "@folder:uid?general", "=page", "uid"}, Lookups: where}}
	for _, x := range []struct {
		name string
		op   ProfileOp
		want [][]string
	}{
		{"a container from the call", ProfileOp{Op: "save", Tier: Write, Reading: Reading{ObjectArgs: []string{"=folder", "to?", "=page", "page.uid?"}}},
			[][]string{{"=folder", "@folder:page.uid?general", "=page", "page.uid"}}},
		{"a variant's container from the call", ProfileOp{Op: "save", Tier: Write, Reading: Reading{OpArg: "m", Variants: map[string]string{"new": Write, "move": Write},
			ObjectArgs: []string{"=folder", "@folder:uid", "=page", "uid"}, Lookups: where, VariantObjects: map[string][]string{"move": {"=folder", "to", "=page", "id"}}}},
			[][]string{{"=folder", "@folder:id?general", "=page", "id"}}},
		{"looked up already", get, nil},
		{"looked up besides", ProfileOp{Op: "save", Tier: Write, Reading: Reading{ObjectArgs: []string{"=folder", "to", "=page", "id"}, Lookups: where,
			AlsoObjects: [][]string{{"=folder", "@folder:id", "=page", "id"}}}}, nil},
		{"things of another kind", ProfileOp{Op: "save", Tier: Write, Reading: Reading{ObjectArgs: []string{"=folder", "to", "=rule", "id"}}}, nil},
		{"another form", ProfileOp{Op: "save", Tier: Write, Reading: Reading{ObjectArgs: []string{"=folder", "to"}}}, nil},
	} {
		op, added := Profile{Operations: []ProfileOp{get, x.op}}.Place(x.op)
		if fmt.Sprint(added) != fmt.Sprint(x.want) {
			t.Errorf("%s: %v", x.name, added)
		}
		if err := op.confirm("s", "d").Valid(); err != nil {
			t.Errorf("%s: %v", x.name, err)
		}
	}
}

func TestPlacedCallNeedsBothPlaces(t *testing.T) {
	get := ProfileOp{Op: "get", Tier: Read, Reading: Reading{ObjectArgs: []string{"=folder", "@folder:uid", "=page", "uid"}, Lookups: folder}}
	save := ProfileOp{Op: "save", Tier: Write, Reading: Reading{ObjectArgs: []string{"=folder", "to", "=page", "id"}}}
	op, _ := Profile{Operations: []ProfileOp{get, save}}.Place(save)
	got, why := op.confirm("s", "d").Read(args(t, `{"to":"eng","id":"a"}`), Sources{Find: where})
	if why != "" || len(got) != 2 || got[0].Object != "folder/eng/page/a" || got[1].Object != "folder/ops/page/a" {
		t.Fatalf("%+v %q", got, why)
	}
}

func TestOnlyNamedThingsCount(t *testing.T) {
	op := ProfileOp{Reading: Reading{ObjectArgs: []string{"space?", "id?"},
		AlsoObjects: [][]string{{"=user", "user?"}, {"@space:from?", "from?"}, {"=source", "source?default"}, {"to?", "=page"}, {"=x"}}}}
	want := [][]string{{"=user", "user"}, {"@space:from?", "from"}, {"=source", "source?default"}, {"to", "=page"}, {"=x"}}
	if got := op.OnlyNamed(); !slices.EqualFunc(got.AlsoObjects, want, slices.Equal) || op.AlsoObjects[0][1] != "user?" || got.ObjectArgs[1] != "id?" {
		t.Errorf("%+v", got)
	}
	op.ObjectArgs = nil
	if got := op.OnlyNamed(); got.AlsoObjects[0][1] != "user?" {
		t.Errorf("without another object: %q", got.AlsoObjects)
	}
}
