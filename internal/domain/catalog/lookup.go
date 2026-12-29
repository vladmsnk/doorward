package catalog

import (
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

// Lookup asks the server itself about a value of the call, such as which
// folder a dashboard is in: "with" and the value under "arg" are the
// arguments of the read operation "tool", "take" is where its JSON answer
// has the result, and an error that contains "absent" means there is no
// such thing.
type Lookup struct {
	Tool   string            `json:"tool"`
	Arg    string            `json:"arg"`
	With   map[string]string `json:"with,omitempty"`
	Take   string            `json:"take"`
	Absent string            `json:"absent,omitempty"`
}

// Finder answers a lookup. exists is false when there is no such thing.
type Finder func(l Lookup, value string) (result string, exists bool, err error)

// Variant is the variant of the read operation the lookup uses, "" when
// that has none.
func (l Lookup) Variant(c *Confirmation) string {
	if c == nil || len(c.Variants) == 0 {
		return ""
	}
	if v := l.With[c.OpArg]; c.OpArg != "" && v != "" {
		return v
	}
	return Unsaid
}

// From takes the result out of a JSON answer; "" when it has none there.
func (l Lookup) From(answer []byte) (string, bool) {
	v, err := canonical.Parse(answer)
	if err != nil {
		return "", false
	}
	texts, ok := collect(v, strings.Split(l.Take, "."), nil)
	if !ok || len(texts) != 1 {
		return "", false
	}
	return texts[0], true
}
