.PHONY: help build build-all build-linux build-darwin build-windows \
        clean install test fmt vet tidy

BINARY      := stingad
PKG         := ./cmd/stingad
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE        ?= $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
LDFLAGS     := -s -w \
               -X main.Version=$(VERSION) \
               -X main.Commit=$(COMMIT) \
               -X main.Date=$(DATE)
GOFLAGS     := -trimpath -ldflags "$(LDFLAGS)"

help: ## Show this help.
	@awk 'BEGIN{FS=":.*?## "} /^[a-zA-Z_-]+:.*?## /{printf "  \033[36m%-16s\033[0m %s\n",$$1,$$2}' $(MAKEFILE_LIST) | sort

build: ## Build for the current platform.
	go build $(GOFLAGS) -o $(BINARY) $(PKG)

build-linux: ## Build static Linux amd64 binary.
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build $(GOFLAGS) -o $(BINARY)-linux-amd64   $(PKG)

build-darwin: ## Build static macOS amd64 + arm64 binaries.
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build $(GOFLAGS) -o $(BINARY)-darwin-amd64  $(PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build $(GOFLAGS) -o $(BINARY)-darwin-arm64  $(PKG)

build-windows: ## Build static Windows amd64 binary.
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $(GOFLAGS) -o $(BINARY)-windows-amd64.exe $(PKG)

build-all: build-linux build-darwin build-windows ## Build for all release platforms.

install: ## Install the binary into GOBIN.
	go install $(GOFLAGS) $(PKG)

tidy: ## Run go mod tidy.
	go mod tidy

fmt: ## Format source.
	gofmt -w .

vet: ## Run go vet.
	go vet ./...

test: ## Run tests.
	go test ./...

clean: ## Remove built binaries.
	rm -f $(BINARY) $(BINARY)-* dist/ 2>/dev/null || true
	go clean
