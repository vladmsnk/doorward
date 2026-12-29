package catalog

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

func TestAnswersThatCannotBeRead(t *testing.T) {
	for name, x := range map[string]struct {
		a      Answer
		answer string
	}{
		"the list is not there":    {Answer{Each: "items[]", Object: []string{"id"}}, `{"things":[]}`},
		"the list is a text":       {Answer{Each: "[]", Object: []string{"id"}}, `"none found"`},
		"another letter case":      {Answer{Each: "items[]", Object: []string{"id"}}, `{"items":[],"Items":[{"id":1}]}`},
		"a thing is a text":        {Answer{Each: "[]", Object: []string{"id"}}, `["a"]`},
		"a thing is null":          {Answer{Each: "[]", Object: []string{"id"}}, `[null]`},
		"a part is missing":        {Answer{Each: "[]", Object: []string{"repo"}}, `[{"repo":"shop/web"},{"id":1}]`},
		"a part is a list":         {Answer{Each: "[]", Object: []string{"repo"}}, `[{"repo":["shop/web"]}]`},
		"a part climbs":            {Answer{Each: "[]", Object: []string{"repo"}}, `[{"repo":"shop/../pay"}]`},
		"a part is a pattern":      {Answer{Each: "[]", Object: []string{"repo"}}, `[{"repo":"shop/*"}]`},
		"one thing, but it is not": {Answer{Object: []string{"id"}}, `[{"id":1}]`},
	} {
		v, _ := canonical.Parse([]byte(x.answer))
		if got, reason := Things([]Answer{x.a}, []*canonical.Value{v}); reason != AnswerNotRead || got != nil {
			t.Errorf("%s: %v %q", name, got, reason)
		}
	}
}

func TestThings(t *testing.T) {
	for name, x := range map[string]struct {
		a      Answer
		answer string
		want   []string
	}{
		"a list":             {Answer{Each: "[]", Object: []string{"repo", "n"}}, `[{"repo":"shop/web","n":1},{"repo":"shop/web","n":1},{"repo":"pay/api","n":2}]`, []string{"shop/web/1", "pay/api/2"}},
		"lists in lists":     {Answer{Each: "groups[].hits[]", Object: []string{"at.space", "id"}}, `{"groups":[{"hits":[{"at":{"space":"eng"},"id":"a"}]},{"hits":null},{"hits":[{"at":{"space":"hr"},"id":"b"}]}]}`, []string{"eng/a", "hr/b"}},
		"a list in a member": {Answer{Each: "data.hits[]", Object: []string{"id"}}, `{"data":{"hits":[{"id":"a"}]}}`, []string{"a"}},
		"one thing":          {Answer{Object: []string{"=page", "space?none"}}, `{"id":1}`, []string{"page/none"}},
		"null":               {Answer{Each: "[]", Object: []string{"id"}}, `null`, nil},
		"empty":              {Answer{Each: "items[]", Object: []string{"id"}}, `{"items":[]}`, nil},
	} {
		v, _ := canonical.Parse([]byte(x.answer))
		things, reason := Things([]Answer{x.a}, []*canonical.Value{v})
		var got []string
		for _, th := range things {
			got = append(got, th.Object)
		}
		if reason != "" || !slices.Equal(got, x.want) {
			t.Errorf("%s: %v %q", name, got, reason)
		}
	}
}

func TestTooManyThings(t *testing.T) {
	var b strings.Builder
	for i := range maxThings + 1 {
		fmt.Fprintf(&b, `,{"id":%d}`, i)
	}
	v, _ := canonical.Parse([]byte("[" + b.String()[1:] + "]"))
	if _, reason := Things([]Answer{{Each: "[]", Object: []string{"id"}}}, []*canonical.Value{v}); reason != AnswerTooLarge {
		t.Fatal(reason)
	}
}

func TestAnswerDescriptions(t *testing.T) {
	c := Confirmation{Op: "issue_read", Tier: Read, Reading: Reading{OpArg: "method", Variants: map[string]string{"get": Read, "links": Read}}}
	for _, a := range []Answer{
		{},
		{Object: []string{"@folder:id"}},
		{Object: []string{"ids[]"}},
		{Object: []string{""}},
		{Each: "items", Object: []string{"id"}},
		{Each: "a..b[]", Object: []string{"id"}},
		{Each: "a[][]", Object: []string{"id"}},
		{Variants: []string{"other"}, Object: []string{"id"}},
	} {
		if c.Answers = []Answer{a}; !errors.Is(c.Valid(), ErrReading) {
			t.Errorf("%+v is taken", a)
		}
	}
	c.Answers = []Answer{{Variants: []string{"links"}, Each: "[]", Object: []string{"id"}, As: "issue_read:get"}, {Object: []string{"id"}}}
	if err := c.Valid(); err != nil {
		t.Fatal(err)
	}
	if got := c.AnswersOf("issue_read:links"); len(got) != 2 || got[0].As != "issue_read:get" || got[1].As != "issue_read:links" {
		t.Fatalf("%+v", got)
	}
	if got := c.AnswersOf("issue_read:get"); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
}

func FuzzThings(f *testing.F) {
	f.Add([]byte(`{"items":[{"repo":"shop/web","n":1}]}`))
	f.Add([]byte(`{"items":[{"repo":"..","n":1}]}`))
	f.Fuzz(func(t *testing.T, answer []byte) {
		v, err := canonical.Parse(answer)
		if err != nil {
			return
		}
		things, reason := Things([]Answer{{Each: "items[]", Object: []string{"repo", "n?none"}}}, []*canonical.Value{v})
		if reason != "" && things != nil {
			t.Fatal("things beside a reason")
		}
		for _, th := range things {
			for _, s := range strings.Split(th.Object, Separator) {
				if unusable(s) {
					t.Fatalf("%q", th.Object)
				}
			}
		}
	})
}
