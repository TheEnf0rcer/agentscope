SHELL := /bin/bash
.DEFAULT_GOAL := help
GO ?= go
NPM ?= npm

.PHONY: help deps web web-deps build-go build run seed test test-go vet fmt fmt-check e2e smoke docker-build docker-up docker-down clean

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-14s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

deps: web-deps ## Install Go and web dependencies
	$(GO) mod download

web-deps: ## Install pinned web dependencies from the lockfile
	cd web && $(NPM) ci

web: web-deps ## Typecheck, build the static UI and embed it into internal/webui/dist
	cd web && $(NPM) run typecheck && $(NPM) run build
	rm -rf internal/webui/dist
	mkdir -p internal/webui/dist
	cp -R web/out/. internal/webui/dist/

build-go: ## Build server and mock MCP binaries
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/agentscope ./cmd/agentscope
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/mock-mcp ./cmd/mock-mcp

build: web build-go ## Build the embedded UI and both Go binaries

run: build ## Build and start AgentScope with config/agentscope.yaml (required agent auth)
	./bin/agentscope --config ./config/agentscope.yaml

run-dev: build ## Build and start the local synthetic demo with config/agentscope.dev.yaml (development agent auth)
	./bin/agentscope --config ./config/agentscope.dev.yaml

seed: build ## Rebuild and start the demo with config/agentscope.dev.yaml and demo seeding forced on
	./bin/agentscope --config ./config/agentscope.dev.yaml --seed-demo

test: test-go ## Run all Go tests
test-go: ## Run all Go tests
	$(GO) test ./... -count=1

vet: ## Run go vet
	$(GO) vet ./...

fmt: ## Format Go sources
	gofmt -w cmd internal

fmt-check: ## Fail if Go sources are not formatted
	@unformatted=$$(gofmt -l cmd internal); if [ -n "$$unformatted" ]; then echo "Unformatted files:"; echo "$$unformatted"; exit 1; fi

e2e: build ## Run Playwright E2E against a fresh seeded server on :3100
	cd web && npx playwright test

smoke: ## Smoke-check a running server (BASE_URL defaults to http://127.0.0.1:8080)
	bash scripts/smoke.sh "$(or $(BASE_URL),http://127.0.0.1:8080)"

docker-build: ## Build the container image (requires Docker)
	docker compose build

docker-up: ## Start with Docker Compose on 127.0.0.1:8080 (requires Docker)
	docker compose up --build -d

docker-down: ## Stop Docker Compose services
	docker compose down

clean: ## Remove build artifacts and E2E data (keeps ./data)
	rm -rf bin internal/webui/dist web/out web/.next web/playwright-report web/test-results web/tsconfig.tsbuildinfo .e2e-data
