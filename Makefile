.DEFAULT_GOAL := help

MODULE := $(shell go list -m)

# Version string, from git. Other parts of this repository tag their own
# releases (spec-v0.3.0, zkp-v0.4.0), so only freehold-v* tags count here:
#   - "freehold-v1.0.0"              on a tag
#   - "freehold-v0.1.0-2-gabcdef1"   2 commits past tag freehold-v0.1.0
#   - "abcdef1-dirty"                no such tag, uncommitted changes
#   - "dev"                          git unavailable or no commits
VERSION := $(shell git describe --tags --match 'freehold-v*' --always --dirty 2>/dev/null || echo "dev")
COMMIT  := $(shell git rev-parse HEAD 2>/dev/null || echo "unknown")
DATE    := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")

# Inject build metadata into internal/version. The -X target is the fully
# qualified package path plus the variable name; it must match that package.
LDFLAGS := -s -w \
	-X '$(MODULE)/internal/version.version=$(VERSION)' \
	-X '$(MODULE)/internal/version.commit=$(COMMIT)' \
	-X '$(MODULE)/internal/version.date=$(DATE)'

BUILDFLAGS := -trimpath

GOLANGCI_LINT_VERSION := $(shell cat .golangci-lint-version 2>/dev/null)

.PHONY: help
help:
	@echo "freehold - the Freehold command line tool (Go)"
	@echo ""
	@echo "  make build   Build bin/freehold"
	@echo "  make lint    Run golangci-lint (applies fixes, see .golangci.yml)"
	@echo "  make test    Run the Go tests with the race detector"
	@echo "  make argon2-wasm   Build Argon2id as WebAssembly for the demo user app"
	@echo "  make check-tls     Check that a running demo stack's listeners require a paired key exchange"
	@echo ""
	@echo "The TypeScript, Python and Aiken parts build from their own directories."

.PHONY: build
build:
	@echo "building (version: $(VERSION), commit: $(COMMIT))..."
	@go build $(BUILDFLAGS) -ldflags="$(LDFLAGS)" -o bin/freehold ./cmd/freehold

# Browsers have no Argon2id, so the demo user app runs Go's as WebAssembly.
# wasm_exec.js is the loader that ships with the Go release that built it.
ARGON2_WASM_DIR := demo/apps/user-app/public/argon2

.PHONY: argon2-wasm
argon2-wasm:
	@GOOS=js GOARCH=wasm go build $(BUILDFLAGS) -ldflags="-s -w" -o $(ARGON2_WASM_DIR)/argon2.wasm ./cmd/argon2-wasm
	@cp "$$(go env GOROOT)/lib/wasm/wasm_exec.js" $(ARGON2_WASM_DIR)/wasm_exec.js

# The TLS listeners of a running demo stack, as the host reaches them, and the
# stack's own certificate authority.
TLS_LISTENERS ?= localhost:4501 localhost:4502 localhost:8081 localhost:8082 localhost:8084
TLS_CA ?= infra/secrets/ca.crt

.PHONY: check-tls
check-tls:
	@go run ./cmd/tlscheck -ca "$(TLS_CA)" $(TLS_LISTENERS)

.PHONY: lint
lint:
	@test -n "$(GOLANGCI_LINT_VERSION)" || (echo "missing .golangci-lint-version"; exit 1)
	@test "$$(golangci-lint version --short)" = "$(GOLANGCI_LINT_VERSION)" || (echo "golangci-lint $(GOLANGCI_LINT_VERSION) required"; exit 1)
	@golangci-lint run

.PHONY: test
test:
	@go test -race ./...
