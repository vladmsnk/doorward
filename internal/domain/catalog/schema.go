package catalog

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

// Described is a tool as its server describes it.
type Described struct {
	record.Tool
	Raw *canonical.Value
}

func (d Described) Schema() *canonical.Value { return d.Raw.Get("inputSchema") }

// DescribedFrom reads the tools of one tools/list result.
func DescribedFrom(result []byte) ([]Described, error) {
	answer := append(append([]byte(`{"result":`), result...), '}')
	tools, err := ToolsFromAnswer(answer)
	if err != nil {
		return nil, err
	}
	v, err := canonical.Parse(answer)
	if err != nil {
		return nil, err
	}
	raw := map[string]*canonical.Value{}
	for _, t := range v.Get("result").Get("tools").Items() {
		if name := t.Get("name"); name != nil {
			raw[name.Str()] = t
		}
	}
	out := make([]Described, 0, len(tools))
	for _, t := range tools {
		out = append(out, Described{Tool: t, Raw: raw[t.Name]})
	}
	return out, nil
}

// Findings are what is wrong with a description of how to read a tool.
// Doubts need a person's word, errors a correction.
type Findings struct {
	Errors, Doubts []string
}

func (f *Findings) err(format string, a ...any) {
	f.Errors = append(f.Errors, fmt.Sprintf(format, a...))
}
func (f *Findings) doubt(format string, a ...any) {
	f.Doubts = append(f.Doubts, fmt.Sprintf(format, a...))
}

// Compare holds one operation of a profile against what the server says of
// its tools. The server's words are hints, never proof: they can raise a
// doubt about a tier but not lower one.
func (op ProfileOp) Compare(tools map[string]Described) Findings {
	var f Findings
	t, ok := tools[op.Op]
	if !ok {
		f.err("%s: the server has no such tool", op.Op)
		return f
	}
	if !ValidTier(op.Tier) {
		f.err("%s: tier %q is not read, write or critical", op.Op, op.Tier)
	}
	if err := op.confirm("", "").Valid(); err != nil {
		f.err("%s: %v", op.Op, err)
	}
	schema := t.Schema()
	for _, path := range op.paths() {
		if missing, known := inSchema(schema, strings.Split(path, ".")); missing != "" {
			f.err("%s: no argument %q; there are: %s (a constant part is written \"=word\")", op.Op, missing, strings.Join(known, ", "))
		}
	}
	op.compareVariants(schema, &f)
	for name, l := range op.Lookups {
		if r, ok := tools[l.Tool]; !ok || !r.ReadOnly {
			f.err("%s: lookup %s uses %q, which is no tool the server calls read-only", op.Op, name, l.Tool)
		} else if missing, known := inSchema(r.Schema(), []string{l.Arg}); missing != "" {
			f.err("%s: lookup %s: %s has no argument %q; there are: %s", op.Op, name, l.Tool, missing, strings.Join(known, ", "))
		}
	}
	if lowest := op.lowest(); lowest == Read && !t.ReadOnly {
		f.doubt("%s: drafted as read, but the server does not call it read-only", op.Op)
	}
	if unread := op.unread(schema); len(unread) > 0 {
		f.doubt("%s: %s may name what the call acts on, and nothing reads it", op.Op, strings.Join(unread, ", "))
	}
	return f
}

func (op ProfileOp) lowest() string {
	tiers := slices.Collect(maps.Values(op.Variants))
	if len(tiers) == 0 {
		tiers = []string{op.Tier}
	}
	for _, t := range []string{Read, Write} {
		if slices.Contains(tiers, t) {
			return t
		}
	}
	return Critical
}

func (op ProfileOp) compareVariants(schema *canonical.Value, f *Findings) {
	if op.OpArg == "" {
		for _, m := range membersOf(schema.Get("properties")) {
			if values := enumOf(m.Value); len(values) > 1 && verb.MatchString(m.Name) && op.Text == nil {
				f.err("%s: %q chooses what the call does (%s): set op_arg and give each one a tier in variants", op.Op, m.Name, strings.Join(values, ", "))
			}
		}
		return
	}
	values := enumOf(at(schema, strings.Split(op.OpArg, ".")))
	for _, v := range values {
		if op.Variants[v] == "" {
			f.err("%s: variants leave out %q", op.Op, v)
		}
	}
	for v := range op.Variants {
		if len(values) > 0 && !slices.Contains(values, v) {
			f.err("%s: %q is no value of %s", op.Op, v, op.OpArg)
		}
	}
}

var (
	verb   = regexp.MustCompile(`(?i)^(method|operation|action|command|op|verb|mode)$`)
	naming = regexp.MustCompile(`(?i)(uid|id|ids|uids|name|key|path|url|uri|endpoint|repo|repository|owner|org|project|namespace|folder|database|table|schema|bucket|channel|branch|recipient|to|email|host|server|cluster|queue|topic|file|directory)$`)
)

// objects are all the object_args the operation has.
func (op ProfileOp) objects() [][]string {
	all := slices.Clone(op.AlsoObjects)
	if len(op.ObjectArgs) > 0 {
		all = append(all, op.ObjectArgs)
	}
	for _, v := range slices.Sorted(maps.Keys(op.VariantObjects)) {
		all = append(all, op.VariantObjects[v])
	}
	return all
}

func (op ProfileOp) paths() []string {
	paths := append(slices.Clone(op.OpPresent), op.Refuse...)
	for _, p := range []string{op.ObjectArg, op.OpArg} {
		if p != "" {
			paths = append(paths, p)
		}
	}
	if op.Text != nil {
		paths = append(paths, op.Text.Arg)
	}
	for _, object := range op.objects() {
		for _, s := range object {
			if p, ok := partOf(s); ok && p.path != "" {
				paths = append(paths, p.path)
			}
		}
	}
	return paths
}

func (op ProfileOp) unread(schema *canonical.Value) []string {
	read := map[string]bool{}
	for _, p := range op.paths() {
		first, _, _ := strings.Cut(p, ".")
		read[strings.TrimSuffix(first, eachMark)] = true
	}
	var unread []string
	for _, m := range membersOf(schema.Get("properties")) {
		if !read[m.Name] && naming.MatchString(m.Name) {
			unread = append(unread, m.Name)
		}
	}
	return unread
}

// inSchema follows a path. Where the schema leaves the members open it
// cannot say that one is missing.
func inSchema(schema *canonical.Value, path []string) (missing string, known []string) {
	for _, name := range path {
		name, _ = strings.CutSuffix(name, eachMark)
		properties := schema.Get("properties")
		if properties == nil {
			return "", nil
		}
		next := properties.Get(name)
		if next == nil {
			for _, m := range membersOf(properties) {
				known = append(known, m.Name)
			}
			return name, known
		}
		if schema = next; schema.Get("items") != nil {
			schema = schema.Get("items")
		}
	}
	return "", nil
}

func at(schema *canonical.Value, path []string) *canonical.Value {
	for _, name := range path {
		schema = schema.Get("properties").Get(name)
	}
	return schema
}

func enumOf(v *canonical.Value) []string {
	list := v.Get("enum")
	if list == nil {
		return nil
	}
	var out []string
	for _, i := range list.Items() {
		if i.IsString() {
			out = append(out, i.Str())
		}
	}
	return out
}

// Shapes are the forms the objects of a variant can have, a part that
// varies as "*". It is empty when the calls have no object or a text says it.
func (op ProfileOp) Shapes(variant string) [][]string {
	if op.ObjectArg != "" {
		return [][]string{{"*"}}
	}
	first, own := op.VariantObjects[variant]
	if !own {
		first = op.ObjectArgs
	}
	var shapes [][]string
	for _, object := range append([][]string{first}, op.AlsoObjects...) {
		var shape []string
		for _, s := range object {
			p, _ := partOf(s)
			if p.constant == "" {
				p.constant = "*"
			}
			shape = append(shape, p.constant)
		}
		if len(shape) > 0 {
			shapes = append(shapes, shape)
		}
	}
	return shapes
}

// Fits reports whether a pattern of a rule can match an object of a shape.
func Fits(pattern string, shape []string) bool {
	parts := strings.Split(pattern, Separator)
	if len(parts) < len(shape) && parts[len(parts)-1] != "*" {
		return false
	}
	if len(parts) > len(shape) && shape[len(shape)-1] != "*" {
		return false
	}
	for i := range min(len(parts), len(shape)) {
		if parts[i] != "*" && shape[i] != "*" && parts[i] != shape[i] {
			return false
		}
	}
	return true
}

func membersOf(v *canonical.Value) []canonical.Member {
	if v == nil {
		return nil
	}
	return v.Members()
}
