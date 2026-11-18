package cli

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vladmsnk/doorward/internal/app/inventory"
	"github.com/vladmsnk/doorward/internal/domain/record"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func sampleInventory() inventory.Report {
	at := func(minute int) time.Time { return time.Date(2026, 11, 10, 9, minute, 0, 0, time.UTC) }
	return inventory.Report{
		Records: 9, Calls: 7, Unreadable: 1,
		Head:  "sha256:a8099b336de1f26440f80d8cbfc96bbb50f47c8fea98a52ad09fb657e5b22afa",
		First: at(1), Last: at(40),
		Rows: []inventory.Row{
			{Grade: record.GradeAsserted, Server: "invoices", Calls: 1, FirstSeen: at(8), LastSeen: at(8)},
			{Agent: "=HYPERLINK(\"http://evil.example\",\"click\")", Principal: "+1", OnBehalfOf: "@sum", Grade: record.GradeAsserted, Server: "invoices", Method: "tools/call", Tool: "-2+3", Calls: 1, FirstSeen: at(30), LastSeen: at(30)},
			{Agent: "invoice-assistant", Principal: "svc-invoice-assistant", OnBehalfOf: "alice@example.test", Grade: record.GradeAsserted, Server: "invoices", Method: "tools/call", Tool: "create_payment_draft", Calls: 2, FirstSeen: at(4), LastSeen: at(40)},
			{Agent: "invoice-assistant", Principal: "svc-invoice-assistant", OnBehalfOf: "alice@example.test", Grade: record.GradeAsserted, Server: "invoices", Method: "tools/call", Tool: "<script>alert('x')</script>", Calls: 1, FirstSeen: at(5), LastSeen: at(5)},
			{Agent: "invoice-assistant", Principal: "svc-invoice-assistant", Grade: record.GradeAsserted, Server: "invoices", Method: "tools/list", Calls: 2, FirstSeen: at(1), LastSeen: at(2)},
		},
	}
}

func reportDeps(r inventory.Report, err error) Deps {
	deps := testDeps()
	deps.Inventory = func(string) (inventory.Report, error) { return r, err }
	return deps
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := "testdata/" + name
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from its golden file; run with -update and read the diff\n%s", name, got)
	}
}

func TestReportInventory(t *testing.T) {
	for _, format := range []string{"html", "csv"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run([]string{"report", "inventory", "--journal", "j.jsonl", "--format", format}, &stdout, &stderr, reportDeps(sampleInventory(), nil))
			if code != exitOK || stderr.Len() > 0 {
				t.Fatalf("exit %d, stderr %q", code, stderr.String())
			}
			golden(t, "inventory."+format, stdout.Bytes())
		})
	}
}

func TestReportInventoryOfAnEmptyJournal(t *testing.T) {
	for _, format := range []string{"html", "csv"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run([]string{"report", "inventory", "--journal", "j.jsonl", "--format", format}, &stdout, &stderr, reportDeps(inventory.Report{}, nil))
			if code != exitOK || stderr.Len() > 0 {
				t.Fatalf("exit %d, stderr %q", code, stderr.String())
			}
			golden(t, "inventory-empty."+format, stdout.Bytes())
		})
	}
}

// Text an agent chose is shown, never run: not as markup in the page, not
// as a formula in the sheet (P-3).
func TestReportDoesNotRunWhatAnAgentWrote(t *testing.T) {
	var page, sheet, stderr bytes.Buffer
	Run([]string{"report", "inventory", "--journal", "j"}, &page, &stderr, reportDeps(sampleInventory(), nil))
	Run([]string{"report", "inventory", "--journal", "j", "--format", "csv"}, &sheet, &stderr, reportDeps(sampleInventory(), nil))
	if strings.Contains(page.String(), "<script>alert") || !strings.Contains(page.String(), "&lt;script&gt;alert") {
		t.Error("the page holds a script tag an agent wrote")
	}
	for _, line := range strings.Split(strings.TrimSpace(sheet.String()), "\n")[1:] {
		for _, field := range strings.Split(line, ",") {
			field = strings.Trim(field, `"`)
			if field != "" && strings.ContainsAny(field[:1], "=+-@") {
				t.Errorf("a cell starts a formula: %q in %q", field, line)
			}
		}
	}
}

func TestReportRefuses(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		err        error
		wantCode   int
		wantStderr string
	}{
		{"no report named", []string{"report"}, nil, 2, "usage: doorward report inventory"},
		{"an unknown report", []string{"report", "everything"}, nil, 2, "usage: doorward report inventory"},
		{"no journal", []string{"report", "inventory"}, nil, 2, "usage: doorward report inventory"},
		{"an unknown format", []string{"report", "inventory", "--journal", "j", "--format", "pdf"}, nil, 2, "usage: doorward report inventory"},
		{"an unknown flag", []string{"report", "inventory", "--journal", "j", "--all"}, nil, 2, "flag provided but not defined"},
		{"an extra argument", []string{"report", "inventory", "--journal", "j", "more"}, nil, 2, "usage: doorward report inventory"},
		{"a journal that does not verify", []string{"report", "inventory", "--journal", "j"}, errors.New("line 3: the record's hash does not match its content"), 1, "j: line 3: the record's hash does not match"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(tt.args, &stdout, &stderr, reportDeps(sampleInventory(), tt.err))
			if code != tt.wantCode || !strings.Contains(stderr.String(), tt.wantStderr) || stdout.Len() > 0 {
				t.Errorf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
			}
		})
	}
}
