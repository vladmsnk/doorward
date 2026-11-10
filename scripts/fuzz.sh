#!/bin/sh
# Runs every fuzz target in the module for FUZZTIME each (default 30s).
# `go test -fuzz` takes one target in one package at a time.
set -eu

fuzztime=${FUZZTIME:-30s}
count=0

for pkg in $(go list ./...); do
	targets=$(go test -run '^$' -list '^Fuzz' "$pkg" | grep '^Fuzz' || true)
	for target in $targets; do
		echo "fuzz: $pkg $target for $fuzztime"
		go test -run '^$' -fuzz "^$target\$" -fuzztime "$fuzztime" "$pkg"
		count=$((count + 1))
	done
done

echo "fuzz: $count target(s) ran"
