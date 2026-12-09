# ravnd-core: Build and development targets

.PHONY: all check fmt lint test test-integration vuln build build-node build-agent test-mcp \
       test-coverage test-coverage-func clean

VERSION ?= 0.1.0
LDFLAGS = -s -w -X main.version=$(VERSION) -X main.buildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)

GO_MODULES = . agents/linux

TEST_TIMEOUT=10m
COVERAGE_OUT=coverage.out
COVERAGE_HTML=coverage.html

all: check build

check: fmt lint test vuln

fmt:
	@unformatted="$$(gofmt -l $(GO_MODULES))"; \
	if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi

lint:
	@set -e; for m in $(GO_MODULES); do \
		echo "lint $$m"; \
		(cd $$m && go vet ./... && golangci-lint run --config $(CURDIR)/.golangci.yml ./...); \
	done

test:
	@set -e; for m in $(GO_MODULES); do \
		echo "test $$m"; \
		(cd $$m && go test -race -timeout $(TEST_TIMEOUT) ./...); \
	done

test-integration:
	@set -e; for m in $(GO_MODULES); do \
		echo "integration test $$m"; \
		(cd $$m && go test -race -tags integration -timeout $(TEST_TIMEOUT) ./...); \
	done

vuln:
	@set -e; for m in $(GO_MODULES); do \
		echo "vuln $$m"; \
		(cd $$m && govulncheck ./...); \
	done

build: build-node build-agent

build-node:
	go build -v -ldflags="$(LDFLAGS)" -o bin/ravnd ./cmd/ravnd

build-agent:
	cd agents/linux && GOOS=linux go build -v -o ../../bin/ravnd-agent ./cmd

test-mcp:
	go test -v -timeout $(TEST_TIMEOUT) ./pkg/mcp/... ./pkg/storage/sqlite/...

test-coverage:
	@echo "Running tests with coverage..."
	go test -v -timeout $(TEST_TIMEOUT) -coverprofile=$(COVERAGE_OUT) ./...
	go tool cover -html=$(COVERAGE_OUT) -o $(COVERAGE_HTML)
	@echo "Coverage report generated: $(COVERAGE_HTML)"

test-coverage-func:
	@echo "Running tests with function coverage..."
	go test -v -timeout $(TEST_TIMEOUT) -coverprofile=$(COVERAGE_OUT) ./...
	go tool cover -func=$(COVERAGE_OUT)

clean:
	rm -rf bin/* dist/*
	go clean -cache
