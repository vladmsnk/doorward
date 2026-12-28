package catalog

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/vladmsnk/doorward/internal/domain/canonical"
)

const (
	TextSQL        = "sql"
	TextKubernetes = "kubernetes"

	// Unsaid stands in an object for an optional part the call left out.
	Unsaid = "-"
	// Separator joins the parts of an object, VariantSign an operation and
	// its variant.
	Separator   = "/"
	VariantSign = ":"

	NotRead       = "call_not_read"
	ObjectInvalid = "object_invalid"
)

// Text names the argument whose text holds what a call acts on, and the
// reader of that text.
type Text struct {
	Arg string `json:"arg"`
	As  string `json:"as"`
}

// Found is one thing a text acts on: a variant of the operation, if the
// text tells them apart, and the parts of the object.
type Found struct {
	Variant string
	Object  []string
}

// TextReader lists everything a text acts on, or refuses a text it does
// not read with certainty.
type TextReader func(text string) ([]Found, error)

// Target is one thing a call does. Built says that the object was built
// from parts, which object patterns apply to.
type Target struct {
	Op, Tool, Tier, Object string
	HasObject, Built       bool
}

var ErrReading = errors.New("catalog: unusable description of how to read a call")

// Sources is what reading a call may use beyond its arguments.
type Sources struct {
	Texts map[string]TextReader
	Find  Finder
}

const (
	optionalMark = "?"
	constantMark = "="
	lookupMark   = "@"
	eachMark     = "[]"
)

// part is one entry of object_args: "path", "path?" when it may be
// missing, "path?word" when a missing one means word, "=word" for a
// constant, "@name:path" for a lookup of the value.
type part struct {
	path, constant, lookup, missing string
	optional                        bool
}

func partOf(s string) (part, bool) {
	if word, ok := strings.CutPrefix(s, constantMark); ok {
		return part{constant: word}, !unusable(word)
	}
	p := part{missing: Unsaid}
	var word string
	p.path, word, p.optional = strings.Cut(s, optionalMark)
	if word != "" {
		p.missing = word
		if unusable(word) {
			return p, false
		}
	}
	if rest, ok := strings.CutPrefix(p.path, lookupMark); ok {
		if p.lookup, p.path, ok = strings.Cut(rest, ":"); !ok || p.lookup == "" {
			return p, false
		}
	}
	return p, p.path != ""
}

func unfit(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrReading}, a...)...)
}

// Valid checks the members that say how to read a call.
func (c Confirmation) Valid() error {
	if err := c.validWays(); err != nil {
		return err
	}
	if slices.Contains(c.Refuse, "") {
		return unfit("refuse names no argument")
	}
	for name, l := range c.Lookups {
		if name == "" || l.Tool == "" || l.Arg == "" || l.Take == "" {
			return unfit("lookup %q needs a name, tool, arg and take", name)
		}
	}
	if err := c.validVariants(); err != nil {
		return err
	}
	for _, a := range c.Answers {
		if err := a.valid(c.Variants); err != nil {
			return err
		}
	}
	for _, object := range c.AlsoObjects {
		if len(object) == 0 {
			return unfit("also_objects has an object without parts")
		}
		if err := c.validObject(object, true); err != nil {
			return err
		}
	}
	return c.validObject(c.ObjectArgs, false)
}

func (c Confirmation) validWays() error {
	byText := c.Text != nil && c.Text.As == TextSQL
	picks := c.OpArg != "" || len(c.OpPresent) > 0
	switch {
	case c.ObjectArg != "" && c.builds(), c.Text != nil && (c.ObjectArg != "" || c.builds()):
		return unfit("object_arg, a built object and text exclude each other")
	case c.OpArg != "" && len(c.OpPresent) > 0:
		return unfit("op_arg and op_present exclude each other")
	case c.Text != nil && picks:
		return unfit("text and op_arg or op_present exclude each other")
	case (picks || byText) && len(c.Variants) == 0:
		return unfit("variants are missing: the tier of each value")
	case !picks && !byText && len(c.Variants) > 0:
		return unfit("variants need op_arg or op_present to tell them apart")
	case c.Text != nil && (c.Text.Arg == "" || (c.Text.As != TextSQL && c.Text.As != TextKubernetes)):
		return unfit("text needs arg, and as sql or kubernetes")
	case c.OpDefault != "" && (c.OpArg == "" || c.Variants[c.OpDefault] == ""):
		return unfit("op_default %q is no variant of an op_arg", c.OpDefault)
	}
	return nil
}

func (c Confirmation) validVariants() error {
	for v, tier := range c.Variants {
		if v == "" || !ValidTier(tier) {
			return unfit("variant %q has the tier %q", v, tier)
		}
	}
	for _, name := range c.OpPresent {
		if c.Variants[name] == "" {
			return unfit("op_present names %q, which is no variant", name)
		}
	}
	for v, object := range c.VariantObjects {
		if c.Variants[v] == "" {
			return unfit("variant_objects names %q, which is no variant", v)
		}
		if err := c.validObject(object, false); err != nil {
			return err
		}
	}
	return nil
}

func (c Confirmation) builds() bool {
	return len(c.ObjectArgs) > 0 || len(c.VariantObjects) > 0 || len(c.AlsoObjects) > 0
}

// validObject lets only further objects name each element of a list, one
// list an object.
func (c Confirmation) validObject(object []string, further bool) error {
	lists := 0
	for i, s := range object {
		p, ok := partOf(s)
		switch {
		case !ok:
			return unfit("the part %q has no usable form", s)
		case slices.Contains(object[:i], s):
			return unfit("the part %q is there twice", s)
		case p.lookup != "" && c.Lookups[p.lookup].Tool == "":
			return unfit("the part %q uses a lookup that lookups does not describe", s)
		}
		if strings.Contains(p.path, eachMark) {
			lists++
		}
	}
	if lists > 0 && (!further || lists > 1) {
		return unfit("a list ([]) is for one part of an also_objects entry")
	}
	return nil
}

// Read lists what one call does. A call it cannot read gives a reason and
// no targets: guessing would let the server read it differently.
func (c Confirmation) Read(args *canonical.Value, from Sources) ([]Target, string) {
	for _, path := range c.Refuse {
		if v, ok := argument(args, path); !ok || (v != nil && v.Kind() != canonical.Null) {
			return nil, NotRead
		}
	}
	if c.Text != nil {
		return c.readText(args, from.Texts[c.Text.As])
	}
	t := Target{Op: c.Op, Tool: c.Op, Tier: c.Tier}
	variant, ok := c.variant(args)
	if !ok {
		return nil, NotRead
	}
	if variant != "" {
		t.Op, t.Tier = c.Op+VariantSign+variant, c.Variants[variant]
	}
	if c.ObjectArg != "" {
		v, ok := argument(args, c.ObjectArg)
		if !ok || (v != nil && !v.IsString()) {
			return nil, ObjectInvalid
		}
		if v != nil {
			t.Object, t.HasObject = v.Str(), true
		}
		return []Target{t}, ""
	}
	return c.targets(t, variant, args, from.Find)
}

func (c Confirmation) variant(args *canonical.Value) (string, bool) {
	if c.OpArg != "" {
		v, ok := argument(args, c.OpArg)
		if ok && v == nil && c.OpDefault != "" {
			return c.OpDefault, true
		}
		if !ok || v == nil || !v.IsString() || c.Variants[v.Str()] == "" {
			return "", false
		}
		return v.Str(), true
	}
	present := ""
	for _, name := range c.OpPresent {
		v, ok := argument(args, name)
		if !ok || (v != nil && present != "") {
			return "", false
		}
		if v != nil {
			present = name
		}
	}
	return present, present != "" || len(c.OpPresent) == 0
}

func (c Confirmation) targets(t Target, variant string, args *canonical.Value, find Finder) ([]Target, string) {
	object, own := c.VariantObjects[variant]
	if !own {
		object = c.ObjectArgs
	}
	b := builder{lookups: c.Lookups, find: find, answers: map[string]lookedUp{}}
	var targets []Target
	if len(object) > 0 {
		objects, ok := b.objects(object, args)
		if !ok || len(objects) == 0 {
			return nil, ObjectInvalid
		}
		t.Object, t.HasObject, t.Built = objects[0], true, true
		targets = []Target{t}
	}
	for _, also := range c.AlsoObjects {
		objects, ok := b.objects(also, args)
		if !ok {
			return nil, ObjectInvalid
		}
		for _, o := range objects {
			more := t
			more.Object, more.HasObject, more.Built = o, true, true
			if !slices.Contains(targets, more) {
				targets = append(targets, more)
			}
		}
		if len(object) > 0 && len(targets) > 1 && names(targets[0].Object, objects, also) {
			targets = targets[1:]
		}
	}
	switch {
	case len(targets) > maxTargets:
		return nil, ObjectInvalid
	case len(targets) == 0:
		targets = []Target{t}
	}
	return targets, ""
}

// names reports that one of the objects is the given one with its unsaid
// container looked up. The unsaid form then tells nothing more: the call
// left out what the server answered.
func names(unsaid string, objects, form []string) bool {
	return slices.ContainsFunc(objects, func(object string) bool {
		a, b := strings.Split(unsaid, Separator), strings.Split(object, Separator)
		if len(a) != len(b) || a[len(a)-1] == Unsaid {
			return false
		}
		for i := range a {
			p, _ := partOf(form[min(i, len(form)-1)])
			if a[i] != b[i] && (a[i] != Unsaid || p.lookup == "") {
				return false
			}
		}
		return unsaid != object
	})
}

// maxTargets and maxLookups bound the work one call may cause.
const (
	maxTargets = 64
	maxLookups = 16
)

type builder struct {
	lookups map[string]Lookup
	find    Finder
	answers map[string]lookedUp
}

type lookedUp struct {
	value  string
	exists bool
}

// objects joins the parts of an object: none when a part is not there,
// one for each element when a part goes through a list. ok is false when
// the call cannot be read.
func (b *builder) objects(object []string, args *canonical.Value) (objects []string, ok bool) {
	built := []string{""}
	for i, s := range object {
		p, valid := partOf(s)
		if !valid {
			return nil, false
		}
		values, ok := b.values(p, args, i == len(object)-1)
		if !ok || len(values) == 0 {
			return nil, ok
		}
		var next []string
		for _, start := range built {
			for _, v := range values {
				next = append(next, start+v)
			}
		}
		if built = next; i < len(object)-1 {
			for k := range built {
				built[k] += Separator
			}
		}
	}
	return built, true
}

// values reads a part. Only the last one may be a path of its own, as a
// branch is.
func (b *builder) values(p part, args *canonical.Value, last bool) ([]string, bool) {
	if p.constant != "" {
		return []string{p.constant}, true
	}
	said, ok := collect(args, strings.Split(p.path, "."), nil)
	if !ok || len(said) > maxTargets {
		return nil, false
	}
	var values []string
	for _, v := range said {
		if v != "" && p.lookup != "" {
			found, ok := b.ask(p.lookup, v)
			if !ok || (found.exists && found.value == "" && !p.optional) {
				return nil, false
			}
			if !found.exists {
				continue
			}
			v = found.value
		}
		if v == "" {
			if p.optional {
				values = append(values, p.missing)
			}
			continue
		}
		segments := []string{v}
		if last {
			segments = strings.Split(strings.TrimPrefix(v, Separator), Separator)
		}
		if slices.ContainsFunc(segments, unusable) {
			return nil, false
		}
		values = append(values, strings.Join(segments, Separator))
	}
	return values, true
}

func (b *builder) ask(name, value string) (lookedUp, bool) {
	key := name + "\x00" + value
	if a, known := b.answers[key]; known {
		return a, true
	}
	l, known := b.lookups[name]
	if !known || b.find == nil || unusable(value) || len(b.answers) >= maxLookups {
		return lookedUp{}, false
	}
	v, exists, err := b.find(l, value)
	if err != nil {
		return lookedUp{}, false
	}
	b.answers[key] = lookedUp{v, exists}
	return b.answers[key], true
}

// collect gives the text at a path, "" where there is none, and one for
// each element of a list the path goes through ("panels[].id").
func collect(v *canonical.Value, path []string, texts []string) ([]string, bool) {
	if v == nil || v.Kind() == canonical.Null {
		return append(texts, ""), true
	}
	if len(path) == 0 {
		s, ok := scalar(v)
		return append(texts, s), ok
	}
	name, list := strings.CutSuffix(path[0], eachMark)
	next, ok := member(v, name)
	if !ok || !list || next == nil || next.Kind() == canonical.Null {
		if !ok || list {
			return texts, ok
		}
		return collect(next, path[1:], texts)
	}
	if next.Kind() != canonical.Array {
		return nil, false
	}
	for _, item := range next.Items() {
		if texts, ok = collect(item, path[1:], texts); !ok {
			return nil, false
		}
	}
	return texts, true
}

func (c Confirmation) readText(args *canonical.Value, read TextReader) ([]Target, string) {
	v, ok := argument(args, c.Text.Arg)
	if !ok || v == nil || !v.IsString() || read == nil {
		return nil, NotRead
	}
	found, err := read(v.Str())
	if err != nil || len(found) == 0 {
		return nil, NotRead
	}
	var targets []Target
	for _, f := range found {
		t := Target{Op: c.Op, Tool: c.Op, Tier: c.Tier, Built: true, HasObject: len(f.Object) > 0, Object: strings.Join(f.Object, Separator)}
		if len(c.Variants) > 0 {
			tier, listed := c.Variants[f.Variant]
			if !listed {
				return nil, NotRead
			}
			t.Op, t.Tier = c.Op+VariantSign+f.Variant, tier
		}
		for _, part := range f.Object {
			if part != Unsaid && unusable(part) {
				return nil, ObjectInvalid
			}
		}
		if !slices.Contains(targets, t) {
			targets = append(targets, t)
		}
	}
	return targets, ""
}

// argument finds a value by its path, names joined by ".". It fails if a
// name on the way is present in another letter case, which a folding
// server would read, or if a value on the way is not an object.
func argument(args *canonical.Value, path string) (*canonical.Value, bool) {
	v := args
	for _, name := range strings.Split(path, ".") {
		if v == nil {
			return nil, true
		}
		next, ok := member(v, name)
		if !ok {
			return nil, false
		}
		v = next
	}
	return v, true
}

// member refuses a second name a server could take for the one asked.
func member(v *canonical.Value, name string) (*canonical.Value, bool) {
	if !v.IsObject() {
		return nil, false
	}
	for _, m := range v.Members() {
		if m.Name != name && canonical.FoldKey(m.Name) == canonical.FoldKey(name) {
			return nil, false
		}
	}
	return v.Get(name), true
}

func scalar(v *canonical.Value) (string, bool) {
	if v.IsString() {
		return v.Str(), true
	}
	text := v.Text()
	return text, v.Kind() == canonical.Number && text != "" && strings.Trim(text, "0123456789") == ""
}

// unusable refuses a part that could mean another object once a server
// puts it into an address or a path.
func unusable(part string) bool {
	return part == "" || part == Unsaid || part == "." || part == ".." || part == "*" || strings.TrimSpace(part) != part ||
		strings.ContainsFunc(part, func(r rune) bool { return strings.ContainsRune(`/\?#%`, r) || unicode.IsControl(r) })
}
