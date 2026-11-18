#!/bin/sh
# Runs the whole of Mode A with Docker: PostgreSQL, a demo tool server,
# doorward in front of it, then a few calls. Needs Docker and curl.
set -eu

cd "$(dirname "$0")/.."
docker compose up -d --build --wait

echo "== calls through doorward (HTTP status, then the message)"
scripts/demo-calls.sh http://127.0.0.1:8080/mcp

echo
echo "The audit: http://127.0.0.1:8081   user: doorward   password: demo"
echo "Stop and remove everything, the journal included: docker compose down -v"
