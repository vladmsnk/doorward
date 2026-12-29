package catalog

import (
	"errors"
	"slices"
	"testing"
)

var (
	folder = map[string]Lookup{"folder": {Tool: "get", Arg: "uid", Take: "meta.folder", Absent: "not found"}}
	save   = Confirmation{Op: "save", Tier: Write, Reading: Reading{
		OpPresent: []string{"dashboard", "operations"}, Variants: map[string]string{"dashboard": Write, "operations": Write},
		VariantObjects: map[string][]string{
			"dashboard":  {"folder?general", "dashboard.uid?"},
			"operations": {"@folder:uid?general", "uid"},
		},
		AlsoObjects: [][]string{{"@folder:dashboard.uid?general", "dashboard.uid"}, {"=source", "dashboard.panels[].source.uid"}},
		Lookups:     folder, Refuse: []string{"dashboard.id"},
	}}
	rule = Confirmation{Op: "rule", Tier: Write, Reading: Reading{AlsoObjects: [][]string{{"=source", "data[].source?default"}}}}
	edit = Confirmation{Op: "edit", Tier: Write, Reading: Reading{ObjectArgs: []string{"folder?", "uid?"}, Lookups: folder,
		AlsoObjects: [][]string{{"@folder:uid?general", "uid"}, {"@folder:from", "from"}}}}
	remote = Confirmation{Op: "http", Tier: Critical, Reading: Reading{ObjectArgs: []string{"path"}, OpArg: "method", OpDefault: "GET", Variants: map[string]string{"GET": Read}}}
)

func where(_ Lookup, value string) (string, bool, error) {
	switch value {
	case "gone":
		return "", false, nil
	case "broken":
		return "", false, errors.New("no answer")
	case "loose":
		return "", true, nil
	case "climbs":
		return "../ops", true, nil
	}
	return "ops", true, nil
}

func TestFoundObjectsNotRead(t *testing.T) {
	for _, x := range []struct {
		name, args, why string
		c               Confirmation
	}{
		{"neither way", `{"folder":"eng"}`, NotRead, save},
		{"both ways", `{"dashboard":{},"operations":[]}`, NotRead, save},
		{"both ways, one null", `{"dashboard":{"uid":"a"},"operations":null}`, NotRead, save},
		{"a refused argument", `{"dashboard":{"id":7}}`, NotRead, save},
		{"a refused argument in another case", `{"dashboard":{"ID":7}}`, NotRead, save},
		{"what the lookup needs is missing", `{"operations":[]}`, ObjectInvalid, save},
		{"no answer", `{"operations":[],"uid":"broken"}`, ObjectInvalid, save},
		{"changes what does not exist", `{"operations":[],"uid":"gone"}`, ObjectInvalid, save},
		{"an answer that climbs", `{"operations":[],"uid":"climbs"}`, ObjectInvalid, save},
		{"looks up a path", `{"operations":[],"uid":"a/../b"}`, ObjectInvalid, save},
		{"a second object without an answer", `{"dashboard":{"uid":"broken"}}`, ObjectInvalid, save},
		{"a list that is none", `{"dashboard":{"panels":{}}}`, ObjectInvalid, save},
		{"an element that is none", `{"dashboard":{"panels":["a"]}}`, ObjectInvalid, save},
		{"an element with a list for a name", `{"data":[{"source":["a"]}]}`, ObjectInvalid, rule},
		{"no method and another case", `{"path":"/a","METHOD":"DELETE"}`, NotRead, remote},
		{"a path with a query", `{"path":"/a?x=1"}`, ObjectInvalid, remote},
		{"a path to another host", `{"path":"//evil/a"}`, ObjectInvalid, remote},
	} {
		if got, why := x.c.Read(args(t, x.args), Sources{Find: where}); why != x.why || got != nil {
			t.Errorf("%s: %+v %q", x.name, got, why)
		}
	}
	if _, why := save.Read(args(t, `{"operations":[],"uid":"a"}`), Sources{}); why != ObjectInvalid {
		t.Errorf("without a way to look up: %q", why)
	}
}

func TestFoundObjects(t *testing.T) {
	for _, x := range []struct {
		name, args string
		c          Confirmation
		objects    []string
	}{
		{"new", `{"dashboard":{"title":"x"},"folder":"eng"}`, save, []string{"eng/-"}},
		{"new, with a name of its own", `{"dashboard":{"uid":"gone"},"folder":"eng"}`, save, []string{"eng/gone"}},
		{"new, no folder", `{"dashboard":{}}`, save, []string{"general/-"}},
		{"moved from another folder", `{"dashboard":{"uid":"a"},"folder":"eng"}`, save, []string{"eng/a", "ops/a"}},
		{"stays where it is", `{"dashboard":{"uid":"a"},"folder":"ops"}`, save, []string{"ops/a"}},
		{"changed in place", `{"operations":[],"uid":"a"}`, save, []string{"ops/a"}},
		{"changed in no folder", `{"operations":[],"uid":"loose"}`, save, []string{"general/loose"}},
		{"no folder said", `{"uid":"a"}`, edit, []string{"ops/a"}},
		{"no folder said, in none", `{"uid":"loose"}`, edit, []string{"general/loose"}},
		{"no folder said, not there", `{"uid":"gone"}`, edit, []string{"-/gone"}},
		{"another folder said", `{"uid":"a","folder":"eng"}`, edit, []string{"eng/a", "ops/a"}},
		{"nothing said", `{}`, edit, []string{"-/-"}},
		{"the folder of another thing", `{"uid":"gone","from":"a"}`, edit, []string{"-/gone", "ops/a"}},
		{"a new thing beside another", `{"from":"a"}`, edit, []string{"-/-", "ops/a"}},
		{"with sources", `{"dashboard":{"panels":[{"source":{"uid":"m"}},{},{"source":null},{"source":{"uid":"f"}},{"source":{"uid":"m"}}]}}`, save,
			[]string{"general/-", "source/m", "source/f"}},
		{"a word for a missing one", `{"data":[{"source":"m"},{}]}`, rule, []string{"source/m", "source/default"}},
		{"an empty list", `{"data":[]}`, rule, []string{""}},
		{"a path", `{"path":"/api/folders"}`, remote, []string{"api/folders"}},
	} {
		got, why := x.c.Read(args(t, x.args), Sources{Find: where})
		var objects []string
		for _, g := range got {
			objects = append(objects, g.Object)
		}
		if why != "" || !slices.Equal(objects, x.objects) {
			t.Errorf("%s: %q %q", x.name, objects, why)
		}
	}
}

func TestLookupsAreBounded(t *testing.T) {
	c := Confirmation{Op: "x", Tier: Read, Reading: Reading{AlsoObjects: [][]string{{"@folder:ids[]"}}, Lookups: folder}}
	asked := 0
	count := func(Lookup, string) (string, bool, error) { asked++; return "f", true, nil }
	same, many := `{"ids":["a","a","a"]}`, `{"ids":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q"]}`
	if _, why := c.Read(args(t, same), Sources{Find: count}); why != "" || asked != 1 {
		t.Errorf("the same value was asked %d times, %q", asked, why)
	}
	if _, why := c.Read(args(t, many), Sources{Find: count}); why != ObjectInvalid || asked > maxLookups+1 {
		t.Errorf("asked %d times, %q", asked, why)
	}
}

func TestUnusableFoundReadings(t *testing.T) {
	one := map[string]string{"a": Read}
	for name, r := range map[string]Reading{
		"op_present without variants":      {OpPresent: []string{"a"}},
		"op_present names no variant":      {OpPresent: []string{"b"}, Variants: one},
		"op_present and op_arg":            {OpPresent: []string{"a"}, OpArg: "m", Variants: one},
		"default names no variant":         {OpArg: "m", OpDefault: "b", Variants: one},
		"default without op_arg":           {OpDefault: "a", OpPresent: []string{"a"}, Variants: one},
		"an object of an unknown variant":  {OpArg: "m", Variants: one, VariantObjects: map[string][]string{"b": {"x"}}},
		"an unknown lookup":                {ObjectArgs: []string{"@f:x"}},
		"a lookup without a path":          {ObjectArgs: []string{"@folder"}, Lookups: folder},
		"a lookup that takes nothing":      {ObjectArgs: []string{"x"}, Lookups: map[string]Lookup{"f": {Tool: "get", Arg: "id"}}},
		"a list in the first object":       {ObjectArgs: []string{"a[].b"}},
		"two lists in one object":          {AlsoObjects: [][]string{{"a[].b", "c[].d"}}},
		"a constant that is a path":        {ObjectArgs: []string{"=a/b"}},
		"a word for a missing one, a star": {ObjectArgs: []string{"a?*"}},
		"an empty further object":          {AlsoObjects: [][]string{{}}},
		"a refused argument without name":  {Refuse: []string{""}},
	} {
		if (Confirmation{Op: "op", Tier: Read, Reading: r}).Valid() == nil {
			t.Error(name)
		}
	}
	for _, c := range []Confirmation{save, rule, remote} {
		if err := c.Valid(); err != nil {
			t.Errorf("%s: %v", c.Op, err)
		}
	}
}
