package catalog

import (
	"maps"
	"slices"
	"strings"
)

// Place adds to op the places its things really lie in. An operation that
// takes both a container and a thing from the call would otherwise believe
// the caller: "dashboard ops-1 in folder eng" reads as allowed in eng. Where
// another operation of the profile looks the container of such a thing up,
// op must do so too. Added objects only narrow: all of a call's have to be
// allowed.
func (p Profile) Place(op ProfileOp) (ProfileOp, [][]string) {
	var added [][]string
	for _, object := range op.objects() {
		for _, o := range p.Operations {
			for _, other := range o.objects() {
				found, lookup, ok := placed(object, other)
				if !ok || slices.ContainsFunc(op.objects(), func(have []string) bool { return sameParts(have, found) }) {
					continue
				}
				op.AlsoObjects = append(slices.Clone(op.AlsoObjects), found)
				op.Lookups = maps.Clone(op.Lookups)
				if op.Lookups == nil {
					op.Lookups = map[string]Lookup{}
				}
				if _, own := op.Lookups[lookup]; !own {
					op.Lookups[lookup] = o.Lookups[lookup]
				}
				added = append(added, found)
			}
		}
	}
	return op, added
}

// OnlyNamed makes a further object count only when the call names its
// thing. "user/-" beside the page a call changes says nothing, yet every
// rule for the page would have to allow it. An optional thing that stands
// for a word keeps it, and so does an operation without another object.
func (op ProfileOp) OnlyNamed() ProfileOp {
	if len(op.ObjectArgs) == 0 {
		return op
	}
	also := make([][]string, 0, len(op.AlsoObjects))
	for _, object := range op.AlsoObjects {
		object = slices.Clone(object)
		for i := len(object) - 1; i >= 0; i-- {
			p, _ := partOf(object[i])
			if p.constant != "" {
				continue
			}
			if p.lookup == "" {
				object[i] = strings.TrimSuffix(object[i], optionalMark)
			}
			break
		}
		also = append(also, object)
	}
	op.AlsoObjects = also
	return op
}

// placed gives the object with its container looked up as in other, when
// both have the same form and object takes the container from the call.
func placed(object, other []string) (found []string, lookup string, ok bool) {
	if len(object) != len(other) {
		return nil, "", false
	}
	container, thing, from := -1, -1, part{}
	for i, s := range other {
		if p, _ := partOf(s); p.lookup != "" {
			container, from = i, p
		}
	}
	if container < 0 {
		return nil, "", false
	}
	for i := range other {
		theirs, _ := partOf(other[i])
		ours, _ := partOf(object[i])
		if theirs.constant != ours.constant {
			return nil, "", false
		}
		if theirs.constant == "" && theirs.lookup == "" && theirs.path == from.path {
			thing = i
		}
	}
	if thing < 0 {
		return nil, "", false
	}
	named, _ := partOf(object[container])
	id, _ := partOf(object[thing])
	if named.lookup != "" || id.path == "" || id.lookup != "" || strings.Contains(id.path+named.path, eachMark) {
		return nil, "", false
	}
	found = slices.Clone(object)
	_, optional, marked := strings.Cut(other[container], optionalMark)
	found[container] = lookupMark + from.lookup + ":" + id.path
	if marked {
		found[container] += optionalMark + optional
	}
	found[thing] = id.path
	return found, from.lookup, true
}

func sameParts(a, b []string) bool {
	return slices.EqualFunc(a, b, func(x, y string) bool {
		p, _ := partOf(x)
		q, _ := partOf(y)
		return p.lookup == q.lookup && p.path == q.path && p.constant == q.constant
	})
}
