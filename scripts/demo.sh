#!/bin/sh
# Runs the whole of Mode A on this machine, without Docker: a demo tool
# server, doorward in front of it, a few calls, then the journal check and
# the inventory report. Needs Go and curl.
set -eu

cd "$(dirname "$0")/.."
out=${DEMO_DIR:-demo-data}
mkdir -p "$out" bin
rm -f "$out/journal.jsonl" "$out/inventory.html"

go build -o bin/doorward ./cmd/doorward
go build -o bin/demo-invoices ./cmd/demo-invoices

bin/demo-invoices --listen 127.0.0.1:9090 2>"$out/demo-invoices.log" &
invoices=$!
bin/doorward serve --upstream http://127.0.0.1:9090 --server invoices \
	--journal "$out/journal.jsonl" --listen 127.0.0.1:8080 2>"$out/doorward.log" &
doorward=$!
trap 'kill $invoices $doorward 2>/dev/null || true' EXIT

for _ in 1 2 3 4 5 6 7 8 9 10; do
	if curl -s -o /dev/null http://127.0.0.1:8080/mcp && curl -s -o /dev/null http://127.0.0.1:9090/mcp; then break; fi
	sleep 0.3
done

echo "== calls through doorward (HTTP status, then the message)"
scripts/demo-calls.sh http://127.0.0.1:8080/mcp

kill -TERM $doorward && wait $doorward 2>/dev/null || true

echo
echo "== doorward verify"
bin/doorward verify "$out/journal.jsonl"
bin/doorward report inventory --journal "$out/journal.jsonl" >"$out/inventory.html"
echo
echo "== doorward report inventory --format csv"
bin/doorward report inventory --journal "$out/journal.jsonl" --format csv
echo
echo "journal:   $out/journal.jsonl"
echo "inventory: $out/inventory.html"
