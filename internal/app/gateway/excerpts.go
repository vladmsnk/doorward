package gateway

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	shownCalls      = 24
	shownLast       = 8
	shownAnswer     = 1500
	shownAllAnswers = 4000
	passageSize     = 300
	beginning       = 200

	shortestWord = 3
	stem         = 6
	taskWeight   = 0.5
	cutMark      = " [cut] "
)

// span is a piece of the answer to one call.
type span struct{ call, from, to int }

func (s span) size() int { return s.to - s.from }

// withAnswers picks the calls a model is shown and the pieces of their
// answers that have most to do with the call it is asked about.
func withAnswers(past []pastCall, args, task string) []EarlierCall {
	ranked := rank(past, args, task)
	chosen := choose(past, ranked)
	var out []EarlierCall
	for _, i := range callsToShow(len(past), ranked, chosen) {
		c := past[i].EarlierCall
		c.Answer = join(c.Answer, chosen[i])
		out = append(out, c)
	}
	return out
}

// rank gives the passages that share words with the call or the task, the
// closest first. A word counts for more the fewer passages hold it, so the
// field names every record repeats count for little.
func rank(past []pastCall, args, task string) []span {
	wanted := map[string]float64{}
	eachWord(task, func(w string) { wanted[w] = taskWeight })
	eachWord(args, func(w string) { wanted[w] = 1 })

	type passage struct {
		span
		words []string
		score float64
	}
	var all []passage
	heldBy := map[string]int{}
	for i, c := range past {
		for _, s := range passages(i, c.Answer) {
			p := passage{span: s}
			eachWord(c.Answer[s.from:s.to], func(w string) {
				if wanted[w] > 0 && !slices.Contains(p.words, w) {
					p.words = append(p.words, w)
					heldBy[w]++
				}
			})
			all = append(all, p)
		}
	}
	for i := range all {
		for _, w := range all[i].words {
			all[i].score += wanted[w] * math.Log(1+float64(len(all))/float64(heldBy[w]))
		}
	}
	slices.SortStableFunc(all, func(a, b passage) int {
		return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(b.call, a.call))
	})
	var out []span
	for _, p := range all {
		if p.score > 0 {
			out = append(out, p.span)
		}
	}
	return out
}

// choose fills the room with the ranked passages, and what is left of it
// with the beginnings of the newest answers that have none.
func choose(past []pastCall, ranked []span) map[int][]span {
	chosen, used, room := map[int][]span{}, map[int]int{}, shownAllAnswers
	take := func(s span) {
		if s.size() == 0 || s.size() > room || used[s.call]+s.size() > shownAnswer {
			return
		}
		chosen[s.call] = append(chosen[s.call], s)
		used[s.call] += s.size()
		room -= s.size()
	}
	for _, s := range ranked {
		take(s)
	}
	for i := len(past) - 1; i >= 0; i-- {
		if used[i] == 0 {
			take(span{i, 0, runeStart(past[i].Answer, beginning)})
		}
	}
	return chosen
}

// callsToShow gives the last calls, those with the closest passages and,
// if there is place, the newest of the others, in the order they were made.
func callsToShow(n int, ranked []span, chosen map[int][]span) []int {
	var out []int
	add := func(i int) {
		if len(out) < shownCalls && !slices.Contains(out, i) {
			out = append(out, i)
		}
	}
	for i := n - 1; i >= max(0, n-shownLast); i-- {
		add(i)
	}
	for _, s := range ranked {
		if slices.Contains(chosen[s.call], s) {
			add(s.call)
		}
	}
	for i := n - 1; i >= 0; i-- {
		add(i)
	}
	slices.Sort(out)
	return out
}

func join(text string, spans []span) string {
	if len(spans) == 0 {
		return ""
	}
	slices.SortFunc(spans, func(a, b span) int { return a.from - b.from })
	var out strings.Builder
	end := 0
	for _, s := range spans {
		if s.from > end {
			out.WriteString(cutMark)
		}
		out.WriteString(text[s.from:s.to])
		end = s.to
	}
	if end < len(text) {
		out.WriteString(cutMark)
	}
	return out.String()
}

// passages cuts a text into pieces, at a space where one is near.
func passages(call int, text string) []span {
	var out []span
	for from := 0; from < len(text); {
		to := from + runeStart(text[from:], passageSize)
		if to < len(text) {
			if i := strings.LastIndexByte(text[from+passageSize/2:to], ' '); i >= 0 {
				to = from + passageSize/2 + i
			}
		}
		out = append(out, span{call, from, to})
		from = to
	}
	return out
}

// runeStart is the last place up to n where a character begins, or the end.
func runeStart(s string, n int) int {
	if len(s) <= n {
		return len(s)
	}
	for i := n; i > 0 && i > n-utf8.UTFMax; i-- {
		if utf8.RuneStart(s[i]) {
			return i
		}
	}
	return n
}

// eachWord calls f with the beginning of every word, which most forms of a
// word share, and with every number whole.
func eachWord(text string, f func(string)) {
	for w := range strings.FieldsFuncSeq(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		w = strings.ToLower(w)
		if strings.ContainsFunc(w, unicode.IsDigit) {
			if utf8.RuneCountInString(w) >= shortestWord || !strings.ContainsFunc(w, unicode.IsLetter) {
				f(w)
			}
			continue
		}
		if runes := []rune(w); len(runes) >= shortestWord {
			f(string(runes[:min(len(runes), stem)]))
		}
	}
}
