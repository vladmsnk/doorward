package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func golden(t *testing.T, name string) []string {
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
		var h head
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
		"digest changed":      {2, `"digest":"8`, `"digest":"9`, "digest"},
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

func TestPinnedKeys(t *testing.T) {
	lines := golden(t, "journal-patches.jsonl")
	var tr struct {
		Keys []trustKey `json:"keys"`
	}
	_ = json.Unmarshal([]byte(lines[0]), &tr)
	dir := t.TempDir()
	write := func(keys []trustKey) string {
		b, _ := json.Marshal(map[string]any{"keys": keys})
		p := dir + "/doorward.json"
		_ = os.WriteFile(p, b, 0o600)
		return p
	}
	all, err := pinnedKeys(write(tr.Keys))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify(strings.NewReader(strings.Join(lines, "\n")+"\n"), all); err != nil {
		t.Fatalf("with the configured keys: %v", err)
	}
	onlyAnna, _ := pinnedKeys(write(tr.Keys[:1]))
	if _, err := verify(strings.NewReader(strings.Join(lines, "\n")+"\n"), onlyAnna); err == nil || !strings.Contains(err.Error(), "not a trusted key") {
		t.Fatalf("a patch signed by a key not configured must fail: %v", err)
	}
}

func TestFoldedDuplicateIsNotCanonical(t *testing.T) {
	lines := golden(t, "journal-patches.jsonl")
	lines[1] = strings.Replace(lines[1], `"rules":`, "\"rule\u017f\":\"x\",\"rules\":", 1)
	if _, err := run(lines); err == nil {
		t.Fatal("a folded duplicate member was accepted")
	}
}
