GO ?= go
PKGS ?= ./...
BIN ?= bin/doorward
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# The commit range scripts/check-dco.sh inspects.
DCO_BASE ?= origin/main
FUZZTIME ?= 30s

# The independent verifier is its own module (spec/verifier.md).
MODULES ?= . verify

.PHONY: build
build:
	$(GO) build -trimpath -ldflags "-X main.version=$(VERSION)" -o $(BIN) ./cmd/doorward
	cd verify && $(GO) build -trimpath -o ../bin/doorward-verify .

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
	for m in $(MODULES); do (cd $$m && $(GO) mod tidy -diff) || exit 1; done

.PHONY: vet
vet:
	for m in $(MODULES); do (cd $$m && $(GO) vet ./...) || exit 1; done

.PHONY: lint
lint:
	golangci-lint run
	cd verify && golangci-lint run --config ../.golangci.yml

# The journal's tests need PostgreSQL 16: point DOORWARD_TEST_POSTGRES_DSN
# at a database they may create schemas in. Without it they are skipped.
.PHONY: test
test:
	for m in $(MODULES); do (cd $$m && $(GO) test -race -count=1 ./...) || exit 1; done

.PHONY: fuzz
fuzz:
	FUZZTIME=$(FUZZTIME) scripts/fuzz.sh


# The MVP demonstration with Docker: PostgreSQL, a demo identity
# provider, a demo Jenkins MCP server, doorward and the seven checks.
.PHONY: demo
demo:
	scripts/demo.sh --clean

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
