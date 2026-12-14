# ravnd-core: Build and development targets

.PHONY: all check fmt lint test test-integration vuln build build-node build-agent dist packages tag test-mcp \
       test-coverage test-coverage-func clean

VERSION ?= $(shell git describe --tags --match 'v*' --dirty 2>/dev/null | sed 's/^v//' | grep . || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS = -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)
AGENT_LDFLAGS = -s -w -X main.version=$(VERSION)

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
	@sh -n install.sh
	@set -e; for s in packaging/scripts/*.sh; do sh -n $$s; done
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
	cd agents/linux && GOOS=linux go build -v -ldflags="$(AGENT_LDFLAGS)" -o ../../bin/ravnd-agent ./cmd

DIST_SERVER = linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64
DIST_AGENT = linux/amd64 linux/arm64

dist:
	@rm -rf dist && mkdir -p dist
	@set -e; for target in $(DIST_SERVER); do \
		os=$${target%/*}; arch=$${target#*/}; ext=""; [ "$$os" = windows ] && ext=".exe"; \
		echo "ravnd $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" \
			-o dist/ravnd_$(VERSION)_$${os}_$${arch}$$ext ./cmd/ravnd; \
	done
	@set -e; for target in $(DIST_AGENT); do \
		os=$${target%/*}; arch=$${target#*/}; \
		echo "ravnd-agent $$os/$$arch"; \
		(cd agents/linux && GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -ldflags="$(AGENT_LDFLAGS)" \
			-o ../../dist/ravnd-agent_$(VERSION)_$${os}_$${arch} ./cmd); \
	done
	@cp agents/linux/ravnd-agent.service dist/
	@cd dist && sha256sum * > SHA256SUMS

PKG_ARCHES = amd64 arm64
PKG_MAINTAINER ?= Ravn-d <packages@ravnd.ai>

packages:
	@command -v nfpm >/dev/null || { echo "nfpm is not installed: go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.1"; exit 1; }
	@test -f dist/ravnd_$(VERSION)_linux_amd64 || { echo "run 'make dist VERSION=$(VERSION)' first"; exit 1; }
	@mkdir -p dist/.pkg
	@sed 's|/usr/local/bin/|/usr/bin/|' agents/linux/ravnd-agent.service > dist/.pkg/ravnd-agent.service
	@set -e; for arch in $(PKG_ARCHES); do for kind in rpm deb; do for pkg in ravnd ravnd-agent; do \
		echo "$$pkg $$kind $$arch"; \
		cp dist/$${pkg}_$(VERSION)_linux_$$arch dist/.pkg/$$pkg; \
		VERSION=$(VERSION) GOARCH=$$arch RAVND_MAINTAINER="$(PKG_MAINTAINER)" \
			nfpm package -f packaging/$$pkg.yaml -p $$kind -t dist/ >/dev/null; \
	done; done; done
	@rm -rf dist/.pkg
	@cd dist && rm -f SHA256SUMS && sha256sum * > SHA256SUMS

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

tag:
	@test -n "$(TAG)" || { echo "Give the new version, for example: make tag TAG=0.4.0"; exit 1; }
	@echo "$(TAG)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$' || { echo "TAG must be three numbers, for example 0.4.0"; exit 1; }
	@test "$$(git branch --show-current)" = main || { echo "Switch to main first: a release is always made from main."; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "The working tree has changes. Commit them or remove them first."; exit 1; }
	@upstream=$$(git rev-parse --abbrev-ref 'main@{upstream}') && git fetch -q "$${upstream%%/*}" && \
		test "$$(git rev-parse main)" = "$$(git rev-parse "$$upstream")" || { echo "main is not the same as GitHub. Push or pull first."; exit 1; }
	@! git rev-parse -q --verify "refs/tags/v$(TAG)" >/dev/null || { echo "The tag v$(TAG) exists. A tag is never moved or used again."; exit 1; }
	@last=$$(git describe --tags --abbrev=0 --match 'v*' 2>/dev/null | sed 's/^v//'); \
		test "$$(printf '%s\n%s\n' "$$last" "$(TAG)" | sort -V | tail -n 1)" = "$(TAG)" || { echo "$(TAG) is not newer than the last release, $$last."; exit 1; }
	@grep -q "latest release is v$(TAG)" README.md || { echo "README.md does not name v$(TAG) as the latest release. Change it and commit first."; exit 1; }
	git tag "v$(TAG)"
	@upstream=$$(git rev-parse --abbrev-ref 'main@{upstream}'); echo "The tag v$(TAG) is made on this machine. To start the release, run: git push $${upstream%%/*} v$(TAG)"

clean:
	rm -rf bin/* dist/*
	go clean -cache
