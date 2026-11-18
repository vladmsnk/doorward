package cli

import (
	"encoding/csv"
	"flag"
	"fmt"
	"html/template"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/vladmsnk/doorward/internal/app/inventory"
)

const reportUsage = "usage: doorward report inventory --journal FILE [--format html|csv]\n"

func report(args []string, stdout, stderr io.Writer, deps Deps) int {
	if len(args) == 0 || args[0] != "inventory" {
		fmt.Fprint(stderr, reportUsage)
		return exitUsage
	}
	var path, format string
	flags := flag.NewFlagSet("doorward report inventory", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&path, "journal", "", "the journal `file` (required)")
	flags.StringVar(&format, "format", "html", "`html` or csv")
	if err := flags.Parse(args[1:]); err != nil {
		return exitUsage
	}
	if path == "" || flags.NArg() > 0 || (format != "html" && format != "csv") {
		fmt.Fprint(stderr, reportUsage)
		return exitUsage
	}
	result, err := deps.Inventory(path)
	if err != nil {
		fmt.Fprintf(stderr, "doorward report: %s: %v\n", path, err)
		return exitFailed
	}
	write := writeInventoryHTML
	if format == "csv" {
		write = writeInventoryCSV
	}
	if err := write(stdout, result); err != nil {
		fmt.Fprintf(stderr, "doorward report: %v\n", err)
		return exitFailed
	}
	return exitOK
}

const timeLayout = "2006-01-02 15:04:05 UTC"

func writeInventoryCSV(w io.Writer, r inventory.Report) error {
	out := csv.NewWriter(w)
	_ = out.Write([]string{"agent", "principal", "on_behalf_of", "identity", "server", "method", "tool", "calls", "first_seen", "last_seen"})
	for _, row := range r.Rows {
		_ = out.Write([]string{
			cell(row.Agent), cell(row.Principal), cell(row.OnBehalfOf), string(row.Grade),
			cell(row.Server), cell(row.Method), cell(row.Tool), strconv.Itoa(row.Calls),
			row.FirstSeen.UTC().Format(time.RFC3339), row.LastSeen.UTC().Format(time.RFC3339),
		})
	}
	out.Flush()
	return out.Error()
}

// cell keeps a spreadsheet from running text an agent chose as a formula.
func cell(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}

func writeInventoryHTML(w io.Writer, r inventory.Report) error {
	return inventoryPage.Execute(w, r)
}

// html/template escapes every value for the place it is written to, so a
// tool or client name cannot become markup or script (P-3).
var inventoryPage = template.Must(template.New("inventory").Funcs(template.FuncMap{
	"known": func(value string) string {
		if value == "" {
			return "unknown"
		}
		return value
	},
	"when": func(t time.Time) string { return t.UTC().Format(timeLayout) },
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Doorward inventory</title>
<style>
body { font: 14px/1.4 system-ui, sans-serif; margin: 2rem; color: #1a1a1a; }
table { border-collapse: collapse; }
th, td { border: 1px solid #ccc; padding: 4px 8px; text-align: left; vertical-align: top; }
th { background: #f2f2f2; }
td.n { text-align: right; }
.unknown { color: #888; font-style: italic; }
dl { display: grid; grid-template-columns: max-content auto; gap: 2px 1rem; }
dt { font-weight: 600; }
dd { margin: 0; }
</style>
</head>
<body>
<h1>Inventory: which agents called which tools</h1>
<dl>
<dt>Journal</dt><dd>{{.Records}} records, chain verified{{if .Head}}, head <code>{{.Head}}</code>{{end}}</dd>
<dt>Calls</dt><dd>{{.Calls}}{{if .Unreadable}}, of which {{.Unreadable}} with a body doorward could not read{{end}}</dd>
{{if .Calls}}<dt>Period</dt><dd>{{when .First}} to {{when .Last}}</dd>{{end}}
<dt>Identity</dt><dd>"asserted" means: as the caller claimed. Doorward did not verify it.</dd>
</dl>
{{if .Rows}}<table>
<thead><tr><th>Agent</th><th>Principal</th><th>On behalf of</th><th>Identity</th><th>Server</th><th>Method</th><th>Tool</th><th>Calls</th><th>First seen</th><th>Last seen</th></tr></thead>
<tbody>
{{range .Rows}}<tr><td{{if not .Agent}} class="unknown"{{end}}>{{known .Agent}}</td><td{{if not .Principal}} class="unknown"{{end}}>{{known .Principal}}</td><td>{{.OnBehalfOf}}</td><td>{{.Grade}}</td><td>{{.Server}}</td><td{{if not .Method}} class="unknown"{{end}}>{{if .Method}}{{.Method}}{{else}}unreadable body{{end}}</td><td>{{.Tool}}</td><td class="n">{{.Calls}}</td><td>{{when .FirstSeen}}</td><td>{{when .LastSeen}}</td></tr>
{{end}}</tbody>
</table>{{else}}<p>No calls are recorded in this journal.</p>{{end}}
</body>
</html>
`))
