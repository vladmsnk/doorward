// Package manifest reads which objects a Kubernetes manifest names
// (spec/catalog.md).
package manifest

import (
	"errors"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
)

var ErrNotRead = errors.New("manifest: not read")

// Read lists every object of every document as namespace and kind. It
// refuses what another YAML reader could take for something else:
// aliases, tags, directives, repeated keys, unusual line breaks, and keys
// that differ from the ones it reads only in letter case.
func Read(text string) ([]catalog.Found, error) {
	if strings.ContainsAny(text, "\x00\u0085\u2028\u2029\ufeff") || strings.Contains(strings.ReplaceAll(text, "\r\n", "\n"), "\r") {
		return nil, ErrNotRead
	}
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "%") || strings.HasPrefix(line, "...") {
			return nil, ErrNotRead
		}
	}
	dec := yaml.NewDecoder(strings.NewReader(text))
	var found []catalog.Found
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, ErrNotRead
		}
		if len(doc.Content) == 1 && doc.Content[0].Tag == "!!null" {
			continue
		}
		f, err := object(&doc)
		if err != nil {
			return nil, err
		}
		found = append(found, f)
	}
	if len(found) == 0 {
		return nil, ErrNotRead
	}
	return found, nil
}

func object(doc *yaml.Node) (catalog.Found, error) {
	if len(doc.Content) != 1 || !plain(doc.Content[0]) {
		return catalog.Found{}, ErrNotRead
	}
	root := doc.Content[0]
	kind, ok := text(root, "kind")
	if !ok || kind == "" {
		return catalog.Found{}, ErrNotRead
	}
	// A list holds objects of its own.
	if items, ok := member(root, "items"); !ok || items != nil {
		return catalog.Found{}, ErrNotRead
	}
	meta, ok := member(root, "metadata")
	if !ok || meta == nil || meta.Kind != yaml.MappingNode {
		return catalog.Found{}, ErrNotRead
	}
	namespace, ok := text(meta, "namespace")
	if !ok {
		return catalog.Found{}, ErrNotRead
	}
	if namespace == "" {
		namespace = catalog.Unsaid
	}
	return catalog.Found{Object: []string{namespace, kind}}, nil
}

// plain refuses aliases, anchors, merges, explicit tags and repeated keys
// anywhere.
func plain(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode || n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 {
		return false
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" || seen[k.Value] {
				return false
			}
			seen[k.Value] = true
		}
	}
	for _, c := range n.Content {
		if !plain(c) {
			return false
		}
	}
	return true
}

func member(n *yaml.Node, name string) (*yaml.Node, bool) {
	var found *yaml.Node
	if n.Kind != yaml.MappingNode {
		return nil, false
	}
	for i := 0; i < len(n.Content); i += 2 {
		switch k := n.Content[i].Value; {
		case k == name:
			found = n.Content[i+1]
		case strings.EqualFold(k, name):
			return nil, false
		}
	}
	return found, true
}

// text gives a string member, "" when it is absent.
func text(n *yaml.Node, name string) (string, bool) {
	v, ok := member(n, name)
	if !ok || v == nil {
		return "", ok
	}
	return v.Value, v.Kind == yaml.ScalarNode && v.Tag == "!!str"
}
