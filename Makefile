GO ?= go
PKGS ?= ./...
BIN ?= bin/doorward
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# The commit range scripts/check-dco.sh inspects.
DCO_BASE ?= origin/main
FUZZTIME ?= 30s

.PHONY: build
build:
	$(GO) build -trimpath -ldflags "-X main.version=$(VERSION)" -o $(BIN) ./cmd/doorward

.PHONY: fmt
fmt:
	$(GO) fmt $(PKGS)

.PHONY: fmt-check
fmt-check:
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "these files are not gofmt-clean:"; echo "$$unformatted"; exit 1; \
	fi

.PHONY: tidy-check
tidy-check:
	$(GO) mod tidy -diff

.PHONY: vet
vet:
	$(GO) vet $(PKGS)

.PHONY: lint
lint:
	golangci-lint run

# The journal's tests need PostgreSQL 16: point DOORWARD_TEST_POSTGRES_DSN
# at a database they may create schemas in. Without it they are skipped.
.PHONY: test
test:
	$(GO) test -race -count=1 $(PKGS)

.PHONY: fuzz
fuzz:
	FUZZTIME=$(FUZZTIME) scripts/fuzz.sh

# The whole of Mode A with Docker: PostgreSQL, a demo tool server,
# doorward in front of it, a few calls.
.PHONY: demo
demo:
	scripts/demo.sh

.PHONY: dco-check
dco-check:
	scripts/check-dco.sh $(DCO_BASE) HEAD

# Refuse, before they exist, commits that dco-check would refuse.
.PHONY: hooks
hooks:
	git config core.hooksPath scripts/hooks

# What CI runs on every pull request, in the same order. The fuzz job runs
# beside it: `make fuzz`.
.PHONY: ci
ci: tidy-check fmt-check vet lint test

.PHONY: clean
clean:
	rm -rf bin dist *.out *.cover
