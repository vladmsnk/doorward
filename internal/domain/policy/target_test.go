package policy

import (
	"testing"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
)

func TestObjectsBuiltFromParts(t *testing.T) {
	for _, x := range []struct {
		name, rule, object, effect string
		built, matches             bool
	}{
		{"allow exact", "shop/web", "shop/web", Allow, true, true},
		{"allow, other owner", "shop/web", "labs/web", Allow, true, false},
		{"allow, other case", "shop/web", "Shop/web", Allow, true, false},
		{"allow does not reach beneath", "shop/web", "shop/web/main", Allow, true, false},
		{"allow a segment", "*/ConfigMap", "staging/ConfigMap", Allow, true, true},
		{"allow a segment, other end", "*/ConfigMap", "staging/Secret", Allow, true, false},
		{"allow the rest", "shop/web/*", "shop/web/feature/x", Allow, true, true},
		{"allow the rest needs one", "shop/web/*", "shop/web", Allow, true, false},
		{"allow never matches what was left out", "*/Pod", "-/Pod", Allow, true, false},
		{"allow what was left out by name", "-/Pod", "-/Pod", Allow, true, true},
		{"a star in one plain argument is only a star", "*", "deploy-prod", Allow, false, false},
		{"a star in the middle of a word is only that", "sh*/web", "shop/web", Allow, true, false},
		{"deny in another case", "shop/web/main", "Shop/Web/MAIN", Deny, true, true},
		{"deny reaches beneath", "shop/billing", "shop/billing/main", Deny, true, true},
		{"deny does not reach above", "shop/billing/main", "shop/billing", Deny, true, false},
		{"deny matches what was left out", "*/Secret", "-/Secret", Deny, true, true},
		{"deny does not match part of a word", "shop/bill", "shop/billing", Deny, true, false},
		{"deny one plain argument in another case", "Deploy-Prod", "deploy-prod", Deny, false, true},
	} {
		c := call("op", catalog.Write)
		c.Object, c.HasObject, c.Built = x.object, true, x.built
		r := Rule{Agent: Any, Server: "ci", Ops: []string{"op"}, Objects: []string{x.rule}, Effect: x.effect}
		if r.matches(c) != x.matches {
			t.Errorf("%s", x.name)
		}
	}
}

func TestVariants(t *testing.T) {
	c := call("issue_write:delete", catalog.Critical)
	c.Tool = "issue_write"
	rule := func(op, effect string) Rule {
		return Rule{Agent: Any, Server: "ci", Ops: []string{op}, Effect: effect}
	}
	for _, x := range []struct {
		name string
		s    *State
		want string
	}{
		{"the tool's name opens no variant", state(rule("issue_write", Allow)), ReasonNotAllowed},
		{"another variant", state(rule("issue_write:create", Allow)), ReasonNotAllowed},
		{"a star opens no critical variant", state(rule(Any, Allow)), ReasonNotAllowed},
		{"the variant", state(rule("issue_write:delete", Allow)), ReasonAllowed},
		{"the tool's name closes every variant", state(rule("issue_write:delete", Allow), rule("issue_write", Deny)), ReasonDenied},
	} {
		if d := Decide(c, x.s, now); d.Reason != x.want {
			t.Errorf("%s: %+v", x.name, d)
		}
	}
}

func TestPeople(t *testing.T) {
	for _, x := range []struct {
		name, person, effect string
		people               []string
		matches              bool
	}{
		{"anyone", "carla", Allow, nil, true},
		{"listed", "anna", Allow, []string{"boris", "anna"}, true},
		{"not listed", "carla", Allow, []string{"boris", "anna"}, false},
		{"nobody is not listed", "", Allow, []string{"anna"}, false},
		{"on its own", "", Allow, []string{Nobody}, true},
		{"a person is not nobody", "anna", Allow, []string{Nobody}, false},
		{"a person who calls themselves nobody", Nobody, Allow, []string{Nobody}, false},
		{"allow in another case", "Anna", Allow, []string{"anna"}, false},
		{"deny in another case", "Anna", Deny, []string{"anna"}, true},
	} {
		c := call("op", catalog.Write)
		c.Person = x.person
		r := Rule{Agent: Any, Server: "ci", Ops: []string{Any}, People: x.people, Effect: x.effect}
		if r.matches(c) != x.matches {
			t.Errorf("%s", x.name)
		}
	}
}

func TestEverythingACallDoesMustBeAllowed(t *testing.T) {
	allow := Rule{Agent: Any, Server: "ci", Ops: []string{"apply"}, Objects: []string{"staging/*"}, Effect: Allow}
	deny := Rule{Agent: Any, Server: "ci", Ops: []string{Any}, Objects: []string{"*/Secret"}, Effect: Deny}
	target := func(object string) catalog.Target {
		return catalog.Target{Op: "apply", Tier: catalog.Critical, Object: object, HasObject: true, Built: true}
	}
	for _, x := range []struct {
		name string
		all  []string
		want string
	}{
		{"all allowed", []string{"staging/Pod", "staging/Service"}, ReasonAllowed},
		{"the last is not", []string{"staging/Pod", "staging/Service", "prod/Pod"}, ReasonNotAllowed},
		{"the first is not", []string{"prod/Pod", "staging/Service"}, ReasonNotAllowed},
		{"a deny is named before a missing grant", []string{"prod/Pod", "staging/Secret"}, ReasonDenied},
	} {
		c := call("apply", catalog.Critical)
		c.Target = target(x.all[0])
		for _, o := range x.all[1:] {
			c.Also = append(c.Also, target(o))
		}
		if d := Decide(c, state(allow, deny), now); d.Reason != x.want {
			t.Errorf("%s: %+v", x.name, d)
		}
	}
}

func TestExcept(t *testing.T) {
	r := Rule{Agent: Any, Server: "ci", Ops: []string{Any}, Objects: []string{"shop/web/*"}, Except: []string{"shop/web/main", "*/*/refs"}, Effect: Allow}
	open := r
	open.Objects = nil
	for _, x := range []struct {
		name    string
		rule    Rule
		object  string
		matches bool
	}{
		{"another branch", r, "shop/web/fix", true},
		{"the excepted one", r, "shop/web/main", false},
		{"in another case", r, "shop/web/Main", false},
		{"its full name", r, "shop/web/refs/heads/main", false},
		{"without objects, not excepted", open, "a/b/c", true},
		{"without objects, excepted", open, "shop/web/main", false},
		{"a call without an object", open, "", false},
	} {
		c := call("op", catalog.Write)
		c.Object, c.HasObject, c.Built = x.object, x.object != "", true
		if x.rule.matches(c) != x.matches {
			t.Errorf("%s", x.name)
		}
	}
}
