STATICCHECK_VERSION ?= v0.8.2

.PHONY: help build run fmt fmt-check vet lint test test-race cover check

help: ## List targets
	@awk -F ':.*## ' '/^[a-z-]+:.*## / {printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build bin/ouroboros
	go build -o bin/ouroboros ./cmd/ouroboros

run: ## Run the TUI from source
	go run ./cmd/ouroboros

fmt: ## Format the code
	gofmt -w cmd internal

fmt-check: ## Fail if any file is not gofmt-formatted
	@out=$$(gofmt -l cmd internal); if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi

vet: ## Run go vet
	go vet ./...

lint: ## Run staticcheck
	go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) ./...

test: ## Run the tests
	go test ./...

test-race: ## Run the tests with the race detector
	go test -race ./...

cover: ## Print test coverage per package
	go test -cover ./...

check: fmt-check vet lint test-race build ## Everything CI runs
