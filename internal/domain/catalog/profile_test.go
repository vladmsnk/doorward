package catalog

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestShippedProfiles(t *testing.T) {
	files, err := filepath.Glob("../../../profiles/*.json")
	if err != nil || len(files) < 4 {
		t.Fatalf("%v %v", files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseProfile(b); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestProfilesRefused(t *testing.T) {
	const op = `{"op":"a","tier":"read","op_arg":"m","variants":{"x":"read"}}`
	for name, s := range map[string]string{
		"a role names the tool, not a variant": `{"operations":[` + op + `],"roles":[{"role":"r","rules":[{"ops":["a"]}]}]}`,
		"a role names a star":                  `{"operations":[` + op + `],"roles":[{"role":"r","rules":[{"ops":["*"]}]}]}`,
		"a role without operations":            `{"operations":[` + op + `],"roles":[{"role":"r","rules":[{"ops":[]}]}]}`,
		"two roles of a name":                  `{"operations":[` + op + `],"roles":[{"role":"r","rules":[{"ops":["a:x"]}]},{"role":"r","rules":[{"ops":["a:x"]}]}]}`,
		"an operation read two ways":           `{"operations":[{"op":"a","tier":"read","object_arg":"x","object_args":["y"]}]}`,
	} {
		if _, err := ParseProfile([]byte(s)); !errors.Is(err, ErrProfile) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRoleOn(t *testing.T) {
	r := Role{Rules: []RoleGrant{{Ops: []string{"a"}, Objects: []string{"{object}/*"}, Except: []string{"{object}/main"}}, {Ops: []string{"b"}, Objects: []string{"{parent}"}}}}
	got := r.On([]string{"shop/web", "shop/docs"})
	if !slices.Equal(got[0].Objects, []string{"shop/web/*", "shop/docs/*"}) || !slices.Equal(got[0].Except, []string{"shop/web/main", "shop/docs/main"}) ||
		!slices.Equal(got[1].Objects, []string{"shop"}) {
		t.Fatalf("%+v", got)
	}
}
