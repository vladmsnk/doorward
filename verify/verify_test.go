package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

func golden(t testing.TB, name string) []string {
	t.Helper()
	b, err := os.ReadFile("../spec/examples/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func run(lines []string) (report, error) {
	return verify(strings.NewReader(strings.Join(lines, "\n")+"\n"), nil)
}

func TestGoldenJournalVerifies(t *testing.T) {
	rep, err := run(golden(t, "journal-patches.jsonl"))
	if err != nil || rep.Records != 9 || rep.Patches != 5 || rep.Decisions != 3 {
		t.Fatalf("%v %+v", err, rep)
	}
}

func TestCheckedJournalVerifies(t *testing.T) {
	lines := golden(t, "journal-checked.jsonl")
	rep, err := run(lines)
	if err != nil || rep.Decisions != 6 || rep.Patches != 1 {
		t.Fatalf("%v %+v", err, rep)
	}
	for i, l := range lines {
		changed := strings.Replace(strings.Replace(l, `"verdict":"deny"`, `"verdict":"pass"`, 1), `"effect":"withheld"`, `"effect":"passed"`, 1)
		if changed == l {
			continue
		}
		if _, err := run(slices.Replace(slices.Clone(lines), i, i+1, changed)); err == nil {
			t.Fatal("a changed verdict or finding went unnoticed")
		}
	}
}

func TestRecordExampleIsNotEvidence(t *testing.T) {
	if _, err := run(golden(t, "journal.jsonl")); err == nil {
		t.Fatal("the record example names a made-up rule set version and carries no real signature")
	}
	lines := golden(t, "journal.jsonl")
	if _, err := run(lines[:2]); err != nil {
		t.Fatalf("its first lines are sound: %v", err)
	}
}

// reseal recomputes hash and prev from line i on, as someone rewriting
// the journal would, so that only the checks beyond the chain can catch
// the edit.
func reseal(t *testing.T, lines []string, i int) []string {
	t.Helper()
	prev := strings.Repeat("0", 64)
	if i > 0 {
		var h struct {
			Hash string `json:"hash"`
		}
		_ = json.Unmarshal([]byte(lines[i-1]), &h)
		prev = h.Hash
	}
	for ; i < len(lines); i++ {
		var m map[string]any
		_ = json.Unmarshal([]byte(lines[i]), &m)
		m["prev"] = prev
		delete(m, "hash")
		b, _ := json.Marshal(m)
		body, err := canonical(b, "")
		if err != nil {
			t.Fatal(err)
		}
		m["hash"] = hex.EncodeToString(sum(body))
		b, _ = json.Marshal(m)
		full, _ := canonical(b, "")
		lines[i] = string(full)
		prev = m["hash"].(string)
	}
	return lines
}

func TestRewrittenJournalIsCaught(t *testing.T) {
	cases := map[string]struct {
		line int
		from string
		to   string
		want string
	}{
		"other key named":     {2, `"kid":"anna"`, `"kid":"guardian"`, "jws header"},
		"class changed":       {2, `"class":"widen"`, `"class":"narrow"`, "class differs"},
		"digest changed":      {2, `"digest":"4`, `"digest":"5`, "digest"},
		"rules_after changed": {2, `"rules_after":"`, `"rules_after":"0`, "rules_after"},
		"patch removed":       {2, "", "", "no patch produced"},
		"version made up":     {8, `"rules":"`, `"rules":"f`, "no patch produced"},
	}
	for name, c := range cases {
		lines := golden(t, "journal-patches.jsonl")
		if name == "patch removed" {
			lines = append(lines[:2], lines[3:]...)
			for j := 2; j < len(lines); j++ {
				var m map[string]any
				_ = json.Unmarshal([]byte(lines[j]), &m)
				m["seq"] = j + 1
				b, _ := json.Marshal(m)
				lines[j] = string(b)
			}
		} else {
			edited := strings.Replace(lines[c.line], c.from, c.to, 1)
			if edited == lines[c.line] {
				t.Fatalf("%s: edit did not apply", name)
			}
			if name == "rules_after changed" {
				edited = strings.Replace(edited, `"rules_after":"0`, `"rules_after":"`, 1)
				edited = strings.Replace(edited, `"rules_after":"`, `"rules_after":"00`, 1)
			}
			lines[c.line] = edited
		}
		lines = reseal(t, lines, min(c.line, 2))
		if _, err := run(lines); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

func TestEditsAreCaught(t *testing.T) {
	cases := map[string]struct {
		edit func([]string) []string
		want string
	}{
		"changed byte":    {func(l []string) []string { l[1] = strings.Replace(l[1], "getJobs", "getJobz", 1); return l }, "line 2: hash"},
		"removed line":    {func(l []string) []string { return append(l[:2], l[3:]...) }, "line 3: seq"},
		"swapped lines":   {func(l []string) []string { l[3], l[4] = l[4], l[3]; return l }, "line 4: seq"},
		"spaces added":    {func(l []string) []string { l[0] = strings.Replace(l[0], ",", ", ", 1); return l }, "line 1: not canonical"},
		"duplicate key":   {func(l []string) []string { l[0] = strings.Replace(l[0], `{"hash"`, `{"hash":"x","hash"`, 1); return l }, "line 1: not canonical"},
		"truncated":       {func(l []string) []string { return l[:len(l)-1] }, ""},
		"last line alone": {func(l []string) []string { return l[len(l)-1:] }, "line 1: seq"},
	}
	for name, c := range cases {
		lines := c.edit(append([]string(nil), golden(t, "journal-patches.jsonl")...))
		_, err := run(lines)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

func TestES6(t *testing.T) {
	for in, want := range map[float64]string{1e21: "1e+21", 1e-7: "1e-7", 0.000001: "0.000001", 123.5: "123.5", 1e20: "100000000000000000000", -2.5e-8: "-2.5e-8"} {
		if got := es6(in); got != want {
			t.Errorf("%v: %s want %s", in, got, want)
		}
	}
	var buf bytes.Buffer
	_ = encode(&buf, &node{kind: 's', s: "a\u0001\"\\é"})
	if buf.String() != `"a\u0001\"\\é"` {
		t.Fatal(buf.String())
	}
}

type configKey struct {
	KID          string   `json:"kid"`
	Role         string   `json:"role"`
	Classes      []string `json:"classes"`
	PublicKey    string   `json:"public_key"`
	MaxTTL       string   `json:"max_ttl,omitempty"`
	RetiredAfter int64    `json:"retired_after,omitempty"`
}

// goldenKeys returns the keys of the golden journal's trust record as a
// doorward.json would list them.
func goldenKeys(t *testing.T, lines []string) []configKey {
	t.Helper()
	var tr struct {
		Keys []configKey `json:"keys"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &tr); err != nil {
		t.Fatal(err)
	}
	return tr.Keys
}

func pin(t *testing.T, keys []configKey) map[string]key {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"keys": keys})
	p := t.TempDir() + "/doorward.json"
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	pinned, err := pinnedKeys(p)
	if err != nil {
		t.Fatal(err)
	}
	return pinned
}

func runPinned(lines []string, pinned map[string]key) error {
	_, err := verify(strings.NewReader(strings.Join(lines, "\n")+"\n"), pinned)
	return err
}

func TestPinnedKeys(t *testing.T) {
	lines := golden(t, "journal-patches.jsonl")
	keys := goldenKeys(t, lines)
	if err := runPinned(lines, pin(t, keys)); err != nil {
		t.Fatalf("with the configured keys: %v", err)
	}
	edit := func(f func(k []configKey)) []configKey {
		c := slices.Clone(keys)
		f(c)
		return c
	}
	cases := map[string]struct {
		keys []configKey
		want string
	}{
		"key not configured":          {keys[:1], "not a trusted key"},
		"class not listed":            {edit(func(k []configKey) { k[1].Classes = []string{"narrow"} }), "may not sign a observe patch"},
		"guardian listed for widen":   {edit(func(k []configKey) { k[0].Role = "guardian" }), "may not sign a widen patch"},
		"signed after retirement":     {edit(func(k []configKey) { k[0].RetiredAfter = 4 }), "line 5: key anna was retired"},
		"guardian beyond its max_ttl": {edit(func(k []configKey) { k[1].MaxTTL = "30m" }), "max_ttl (R-8)"},
	}
	for name, c := range cases {
		if err := runPinned(lines, pin(t, c.keys)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	if err := runPinned(lines, pin(t, edit(func(k []configKey) { k[0].RetiredAfter = 8 }))); err != nil {
		t.Fatalf("patches signed before retirement must verify: %v", err)
	}
}

func TestGuardianEvidenceMustBeAttributable(t *testing.T) {
	for _, reason := range []string{"unauthenticated", "token_revoked"} {
		lines := golden(t, "journal-patches.jsonl")
		lines[1] = strings.Replace(lines[1], `"reason":"not_allowed"`, `"reason":"`+reason+`"`, 1)
		lines = reseal(t, lines, 1)
		if _, err := run(lines); err == nil || !strings.Contains(err.Error(), "line 7: guardian evidence 2") {
			t.Fatalf("a guardian patch citing a call refused as %s: %v", reason, err)
		}
	}
}

func TestMembersAreReadByExactName(t *testing.T) {
	lines := golden(t, "journal-patches.jsonl")
	folded := slices.Clone(lines)
	folded[1] = strings.Replace(folded[1], `"actor":{`, `"actor":{"Agent":"mallory",`, 1)
	folded = reseal(t, folded, 1)
	if _, err := run(folded); err != nil {
		t.Fatalf("a nested member differing only in case is data, and the exact one is read: %v", err)
	}
	extra := slices.Clone(lines)
	extra[1] = strings.Replace(extra[1], `"rules":`, "\"rule\u017f\":\"x\",\"rules\":", 1)
	extra = reseal(t, extra, 1)
	if _, err := run(extra); err == nil || !strings.Contains(err.Error(), "line 2: not a record") {
		t.Fatalf("a member outside the kind's list was accepted: %v", err)
	}
	if _, err := parse([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("an exact duplicate member was accepted")
	}
}

func FuzzVerify(f *testing.F) {
	for _, l := range slices.Concat(golden(f, "journal-patches.jsonl"), golden(f, "journal-withdrawal.jsonl"), golden(f, "journal-checked.jsonl")) {
		f.Add([]byte(l))
	}
	f.Add([]byte(`{"a":1,"A":2,"ſ":[1e21,-0,"\u0001"]}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		_, _ = verify(bytes.NewReader(in), nil)
		out, err := canonical(in, "")
		if err != nil {
			return
		}
		again, err := canonical(out, "")
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("canonical form is not stable: %q -> %q (%v)", out, again, err)
		}
	})
}
