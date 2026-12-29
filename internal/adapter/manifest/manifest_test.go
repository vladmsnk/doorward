package manifest

import (
	"strings"
	"testing"
)

const staging = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: staging}\n"

func TestRefused(t *testing.T) {
	for name, s := range map[string]string{
		"empty": "", "only separators": "---\n---\n", "a word": "x", "a list": "- a", "no kind": "metadata: {name: a}", "no metadata": "kind: A",
		"kind is no string": "kind: 1\nmetadata: {name: a}", "namespace is no string": "kind: A\nmetadata: {namespace: [x]}",
		"namespace twice":      "kind: A\nmetadata: {namespace: staging, namespace: prod}",
		"kind in other case":   "kind: A\nKind: B\nmetadata: {name: a}",
		"metadata as Metadata": staging + "Metadata: {namespace: prod}",
		"an anchor":            "kind: &a A\nmetadata: {name: a}",
		"an alias":             "x: &a prod\nkind: A\nmetadata: {namespace: *a}",
		"a merge":              "kind: A\nmetadata: {<<: {namespace: prod}, name: a}",
		"a tag":                "kind: A\nmetadata: {namespace: !!str prod}",
		"a directive":          "%YAML 1.1\n---\n" + staging,
		"an end marker":        staging + "...\n" + staging,
		"a list of objects":    "kind: List\nitems: []\nmetadata: {name: a}",
		"next line character":  "kind: A\u0085metadata: {name: a}",
		"a bare return":        "kind: A\rmetadata: {name: a}",
		"a broken second":      staging + "---\n{",
	} {
		if f, err := Read(s); err == nil {
			t.Errorf("%s: %v", name, f)
		}
	}
}

func TestObjects(t *testing.T) {
	prod := strings.ReplaceAll(staging, "staging", "prod")
	for s, want := range map[string]string{
		staging:                                          "staging/ConfigMap",
		"---\n" + staging + "---\n":                      "staging/ConfigMap",
		staging + "---\n" + prod:                         "staging/ConfigMap prod/ConfigMap",
		staging + "--- # x\n" + prod:                     "staging/ConfigMap prod/ConfigMap",
		staging + "data:\n  a: |\n    x\n---\n" + prod:   "staging/ConfigMap prod/ConfigMap",
		`{"kind":"ClusterRole","metadata":{"name":"x"}}`: "-/ClusterRole",
	} {
		found, err := Read(s)
		var got []string
		for _, f := range found {
			got = append(got, strings.Join(f.Object, "/"))
		}
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
}

func FuzzRead(f *testing.F) {
	f.Add(staging + "---\n" + staging)
	f.Fuzz(func(t *testing.T, s string) {
		if found, err := Read(s); err == nil && len(found) == 0 {
			t.Fatal("read, and nothing found")
		}
	})
}
