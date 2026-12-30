// Package sqltext reads which tables one SQL statement touches and how
// (spec/catalog.md). It knows a small part of PostgreSQL's language and
// refuses the rest: a statement it reads wrongly would be a hole, one it
// refuses is only an inconvenience.
package sqltext

import (
	"errors"
	"slices"
	"strings"

	"github.com/vladmsnk/doorward/internal/domain/catalog"
)

var ErrNotRead = errors.New("sqltext: statement not read")

const (
	defaultSchema = "public"
	systemSchema  = "pg_catalog"
)

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

var (
	// functions neither read a table nor a file nor run text given to them.
	functions = set(`count sum avg min max coalesce nullif greatest least abs ceil ceiling floor round trunc mod power sqrt sign
		lower upper initcap length char_length substring substr left right trim btrim ltrim rtrim replace position strpos split_part concat concat_ws
		lpad rpad repeat reverse to_char to_date to_number to_timestamp date_trunc date_part extract age now make_date date cast
		row_number rank dense_rank percent_rank ntile lag lead first_value last_value array_agg string_agg bool_and bool_or every
		json_agg jsonb_agg json_build_object jsonb_build_object unnest generate_series stddev variance percentile_cont percentile_disc mode
		numeric decimal varchar char timestamp time interval`)
	// beforeParen are the words an opening parenthesis may follow that is
	// no call of a function.
	beforeParen = set(`select from join where and or not in exists any some all on using as by having when then else case over filter group values
		distinct union intersect except is like ilike between limit offset returning set lateral array partition order with materialized only`)
	// innerFrom are functions with a FROM of their own.
	innerFrom = set("extract substring trim")
	// endsTables are the reserved words that end a list of tables.
	endsTables = set("where group order having limit offset fetch union intersect except window returning")
	refused    = set("table into copy call do merge execute prepare tablesample for vacuum")
)

// Read lists every table a statement names, with select, insert, update or
// delete as the variant and schema and table as the object. The target of
// a write comes first.
func Read(text string) ([]catalog.Found, error) {
	tokens, err := lex(text)
	if err != nil {
		return nil, err
	}
	if n := len(tokens); n > 0 && tokens[n-1].sign(";") {
		tokens = tokens[:n-1]
	}
	r := reader{tokens: tokens, frames: []*frame{{}}}
	for r.at < len(r.tokens) {
		if err := r.step(); err != nil {
			return nil, err
		}
	}
	if len(r.frames) != 1 || r.frames[0].verb == "" || r.frames[0].expect {
		return nil, ErrNotRead
	}
	slices.SortStableFunc(r.found, func(a, b catalog.Found) int { return rank(a.Variant) - rank(b.Variant) })
	if len(r.found) == 0 {
		r.found = []catalog.Found{{Variant: "select"}}
	}
	return r.found, nil
}

func rank(verb string) int {
	if verb == "select" {
		return 1
	}
	return 0
}

// frame is one level of parentheses or brackets.
type frame struct {
	closing string
	// opener is the function the parenthesis belongs to, if it is one.
	opener string
	// verb is the statement of this level: select, insert, update, delete
	// or values; empty before it is known and in a plain expression.
	verb string
	// tables: inside a list of tables. expect: a table must follow.
	tables, expect bool
	// joined: parentheses around tables, as in FROM (a JOIN b).
	joined bool
	// with: between WITH and the statement. ctes are the names in reach.
	with, recursive bool
	ctes            []string
	// body is the name of the common table expression whose text this is.
	body string
}

type reader struct {
	tokens []token
	at     int
	frames []*frame
	found  []catalog.Found
}

func (r *reader) top() *frame { return r.frames[len(r.frames)-1] }

func (r *reader) peek(n int) token {
	if i := r.at + n; i >= 0 && i < len(r.tokens) {
		return r.tokens[i]
	}
	return token{}
}

func (r *reader) step() error {
	t, f := r.peek(0), r.top()
	switch {
	case f.with:
		return r.with(f)
	case t.sign("(") || t.sign("["):
		return r.open(f)
	case t.sign(")") || t.sign("]"):
		return r.close(f)
	case f.expect:
		return r.table(f)
	case t.sign(";"):
		return ErrNotRead
	case t.sign(",") && f.tables:
		f.expect = true
	case t.kind == word && !r.peek(-1).sign("."):
		return r.word(f, t.text)
	case f.verb == "" && len(r.frames) == 1:
		return ErrNotRead
	}
	r.at++
	return nil
}

func (r *reader) word(f *frame, w string) error {
	prev := r.peek(-1)
	first := f.verb == "" && (r.at == 0 || prev.sign("(") || prev.sign(")"))
	r.at++
	switch {
	case refused[w]:
		return ErrNotRead
	case w == "with" && first:
		f.with = true
		if r.peek(0).is("recursive") {
			f.recursive = true
			r.at++
		}
	case w == "select":
		if f.verb == "" && !first {
			return ErrNotRead
		}
		if f.verb == "" || f.verb == "insert" {
			f.verb = "select"
		}
		f.tables, f.joined = false, false
	case w == "values":
		if first {
			f.verb = "values"
		}
	case w == "insert" || w == "delete" || w == "update":
		if !first || f.opener != "" {
			return ErrNotRead
		}
		f.verb = w
		if follow := map[string]string{"insert": "into", "delete": "from"}[w]; follow != "" {
			if !r.peek(0).is(follow) {
				return ErrNotRead
			}
			r.at++
		}
		return r.target(w)
	case w == "from":
		return r.from(f, prev)
	case w == "join":
		if !f.tables {
			return ErrNotRead
		}
		f.expect = true
	case w == "using":
		if !r.peek(0).sign("(") {
			if f.verb != "delete" {
				return ErrNotRead
			}
			f.tables, f.expect = true, true
		}
	case w == "conflict":
		return ErrNotRead
	case endsTables[w]:
		f.tables = false
	case f.verb == "" && len(r.frames) == 1:
		return ErrNotRead
	}
	return nil
}

func (r *reader) from(f *frame, prev token) error {
	switch {
	case prev.is("distinct") && r.compares():
		return nil
	case f.verb == "" && innerFrom[f.opener]:
		return nil
	case f.verb != "select" && f.verb != "update":
		return ErrNotRead
	}
	f.tables, f.expect = true, true
	return nil
}

// compares tells IS [NOT] DISTINCT FROM apart from a column named "is"
// with the label "distinct" before a FROM. The FROM has just been read.
func (r *reader) compares() bool {
	n := -3
	if r.peek(n).is("not") {
		n--
	}
	return r.peek(n).is("is") && !r.peek(n-1).sign(".")
}

// target reads the table a write changes. It is always a table, whatever
// names a WITH gave.
func (r *reader) target(verb string) error {
	if r.peek(0).is("only") {
		r.at++
	}
	name, ok := r.name()
	if !ok {
		return ErrNotRead
	}
	r.add(verb, name)
	if verb == "insert" && r.peek(0).sign("(") {
		// PostgreSQL also takes a query in parentheses here, and what it
		// reads must not be skipped with the columns.
		if q := r.peek(1); q.is("select") || q.is("table") || q.is("with") {
			return ErrNotRead
		}
		for !r.peek(0).sign(")") {
			if r.peek(0).kind == 0 || r.peek(1).sign("(") {
				return ErrNotRead
			}
			r.at++
		}
		r.at++
	}
	return nil
}

func (r *reader) table(f *frame) error {
	if t := r.peek(0); t.is("only") || t.is("lateral") {
		r.at++
		return nil
	}
	if t := r.peek(0); t.kind == word && (beforeParen[t.text] || refused[t.text] || endsTables[t.text]) {
		return ErrNotRead
	}
	if r.peek(0).kind == word && functions[r.peek(0).text] && r.peek(1).sign("(") {
		f.expect = false
		r.at++
		return nil
	}
	name, ok := r.name()
	if !ok || r.peek(0).sign("(") {
		return ErrNotRead
	}
	f.expect = false
	if len(name) == 1 && r.declared(name[0]) {
		return nil
	}
	r.add("select", name)
	return nil
}

func (r *reader) declared(name string) bool {
	return slices.ContainsFunc(r.frames, func(f *frame) bool { return slices.Contains(f.ctes, name) })
}

// name reads table or schema.table.
func (r *reader) name() ([]string, bool) {
	var name []string
	for {
		t := r.peek(0)
		if !t.name() || t.text == "" {
			return nil, false
		}
		name = append(name, t.text)
		r.at++
		if !r.peek(0).sign(".") {
			return name, len(name) <= 2
		}
		r.at++
	}
}

func (r *reader) add(verb string, name []string) {
	if len(name) == 1 {
		schema := defaultSchema
		if strings.HasPrefix(name[0], "pg_") {
			schema = systemSchema
		}
		name = []string{schema, name[0]}
	}
	r.found = append(r.found, catalog.Found{Variant: verb, Object: name})
}

func (r *reader) open(f *frame) error {
	t, prev := r.peek(0), r.peek(-1)
	inner := &frame{closing: ")"}
	if t.sign("[") {
		inner.closing = "]"
	}
	switch next := r.peek(1); {
	case f.expect && !t.sign("("):
		return ErrNotRead
	case f.expect:
		f.expect = false
		if !next.is("select") && !next.is("with") && !next.is("values") {
			inner.verb, inner.tables, inner.expect, inner.joined = "select", true, true, true
		}
	case t.sign("(") && prev.name() && r.peek(-2).sign("."):
		return ErrNotRead
	case t.sign("(") && prev.kind == quoted:
		return ErrNotRead
	case t.sign("(") && prev.kind == word && functions[prev.text]:
		inner.opener = prev.text
	case t.sign("(") && prev.kind == word && !beforeParen[prev.text]:
		return ErrNotRead
	}
	r.frames = append(r.frames, inner)
	r.at++
	return nil
}

func (r *reader) close(f *frame) error {
	if len(r.frames) == 1 || f.expect || f.with || !r.peek(0).sign(f.closing) {
		return ErrNotRead
	}
	r.frames = r.frames[:len(r.frames)-1]
	r.at++
	if up := r.top(); f.body != "" {
		// Without RECURSIVE a name is in reach only after its own text:
		// inside it, the same name is the real table.
		if !up.recursive {
			up.ctes = append(up.ctes, f.body)
		}
		up.with = r.peek(0).sign(",")
		if up.with {
			r.at++
		}
	}
	return nil
}

// with reads "name [(columns)] AS [[NOT] MATERIALIZED] (" of a WITH list.
func (r *reader) with(f *frame) error {
	t := r.peek(0)
	if !t.name() {
		return ErrNotRead
	}
	r.at++
	if r.peek(0).sign("(") {
		for r.at++; !r.peek(0).sign(")"); r.at++ {
			if !r.peek(0).name() && !r.peek(0).sign(",") {
				return ErrNotRead
			}
		}
		r.at++
	}
	if !r.peek(0).is("as") {
		return ErrNotRead
	}
	r.at++
	if r.peek(0).is("not") {
		r.at++
	}
	if r.peek(0).is("materialized") {
		r.at++
	}
	if !r.peek(0).sign("(") {
		return ErrNotRead
	}
	r.at++
	if f.recursive {
		f.ctes = append(f.ctes, t.text)
	}
	f.with = false
	r.frames = append(r.frames, &frame{closing: ")", body: t.text})
	return nil
}
