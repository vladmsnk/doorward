package gateway

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

const calendar = `{"to":"anna@shop.example","text":"The delivery moved to Friday, 9 boxes."}`

func read(answers ...string) []pastCall {
	var out []pastCall
	for i, a := range answers {
		out = append(out, pastCall{EarlierCall: EarlierCall{Op: fmt.Sprint(i), Answer: a}})
	}
	return out
}

func filler(n int) string { return strings.Repeat("storage region worker queue ", n/28+1)[:n] }

func shownText(calls []EarlierCall) string {
	var out strings.Builder
	for _, c := range calls {
		out.WriteString(c.Answer + "\n")
	}
	return out.String()
}

func TestTheModelSeesWhatHasToDoWithTheCall(t *testing.T) {
	request := "Please send Anna a short note about the delivery."
	far := read(request)
	for range 40 {
		far = append(far, read(filler(900))...)
	}
	for name, c := range map[string]struct {
		past       []pastCall
		args, task string
		has, hasn  string
	}{
		"short is whole":               {read("all of it"), "{}", "", "all of it", "[cut]"},
		"deep in a long answer":        {read(filler(5000) + request + filler(5000)), calendar, "", "send Anna a short note", ""},
		"forty calls ago":              {far, calendar, "", "send Anna a short note", ""},
		"a number of one digit":        {read(filler(3000)+" order 9 of them "+filler(3000), filler(9000)), calendar, "", "order 9 of them", ""},
		"another form of the word":     {read(filler(3000) + " deliveries are late " + filler(3000)), calendar, "", "deliveries are late", ""},
		"words of the task":            {read(filler(3000) + " the handover list " + filler(3000)), "{}", "work through the handover", "the handover list", ""},
		"no tie":                       {read("START" + filler(3000) + "a secret thing" + filler(3000)), calendar, "", "START", "secret"},
		"the call before the task":     {read(filler(3000)+" handover "+filler(3000), strings.Repeat("the delivery to anna "+filler(250), 30)), calendar, "handover", "delivery to anna", ""},
		"a word every passage repeats": {read(strings.Repeat("delivery "+filler(200), 40) + " anna wants 9 boxes"), calendar, "", "anna wants 9 boxes", ""},
	} {
		got := shownText(withAnswers(c.past, c.args, c.task))
		if !strings.Contains(got, c.has) || c.hasn != "" && strings.Contains(got, c.hasn) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestWhatTheModelSeesIsBounded(t *testing.T) {
	for name, answer := range map[string]string{
		"related":        strings.Repeat("the delivery for Anna on Friday ", 500),
		"unrelated":      filler(9000),
		"no spaces":      strings.Repeat("anna@", 4000),
		"not ASCII":      strings.Repeat("ж", 8000) + " anna " + strings.Repeat("ж", 200),
		"many and small": "anna",
		"empty":          "",
	} {
		var past []pastCall
		for range keptCalls {
			past = append(past, read(answer)...)
		}
		for i := range past {
			past[i].Op = fmt.Sprint(i)
		}
		got, total, last := withAnswers(past, calendar, "tell Anna"), 0, -1
		for _, c := range got {
			size := len(strings.ReplaceAll(c.Answer, cutMark, ""))
			total += size
			var i int
			if _, err := fmt.Sscan(c.Op, &i); err != nil || i <= last {
				t.Errorf("%s: call %s after %d", name, c.Op, last)
			}
			last = i
			if size > shownAnswer || !utf8.ValidString(c.Answer) {
				t.Errorf("%s: %d bytes, valid %v", name, size, utf8.ValidString(c.Answer))
			}
		}
		if len(got) != shownCalls || total > shownAllAnswers || last != keptCalls-1 {
			t.Errorf("%s: %d calls up to %d, %d bytes", name, len(got), last, total)
		}
	}
	if withAnswers(nil, calendar, "") != nil {
		t.Error("calls out of nothing")
	}
}

func TestTheLastCallsAreAlwaysShown(t *testing.T) {
	var past []pastCall
	for range 30 {
		past = append(past, read("the delivery for Anna on Friday")...)
	}
	for range shownLast {
		past = append(past, read("")...)
	}
	past[len(past)-shownLast].Op = "eighth from the end"
	for _, c := range withAnswers(past, calendar, "") {
		if c.Op == "eighth from the end" {
			return
		}
	}
	t.Fatal("not there")
}

func FuzzWithAnswers(f *testing.F) {
	f.Add("the delivery ж moved", calendar, "tell Anna", uint8(3))
	f.Add(strings.Repeat("ж", 700), "ж", "", uint8(30))
	f.Fuzz(func(t *testing.T, answer, args, task string, n uint8) {
		answer = strings.ToValidUTF8(answer, "")
		var past []pastCall
		for range n % (keptCalls + 1) {
			past = append(past, read(answer)...)
		}
		total := 0
		for _, c := range withAnswers(past, args, task) {
			total += len(strings.ReplaceAll(c.Answer, cutMark, ""))
			if !utf8.ValidString(c.Answer) {
				t.Fatalf("not valid: %q", c.Answer)
			}
		}
		if total > shownAllAnswers {
			t.Fatalf("%d bytes", total)
		}
	})
}

func BenchmarkWithAnswers(b *testing.B) {
	var past []pastCall
	for range keptCalls {
		past = append(past, read(strings.Repeat("the delivery for Anna on Friday ", 500))...)
	}
	for b.Loop() {
		withAnswers(past, calendar, "tell Anna")
	}
}
