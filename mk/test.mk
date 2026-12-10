# --- Build, Tests & Hygiene ---

.PHONY: build typecheck lint test test-security test-integration check check-docs check-hygiene clean

build: ## Build all TypeScript packages & Next.js web app
	@pnpm build

typecheck: ## Typecheck all workspaces
	@pnpm typecheck

lint: ## Lint all workspaces
	@pnpm lint

test: ## Run package unit tests (Vitest)
	@pnpm test

test-security: ## Run security regression suite (requires PostgreSQL)
	@pnpm test:security

test-integration: ## Run integration test suite (requires PostgreSQL)
	@pnpm test:integration

check-docs: ## Verify local Markdown links across root docs and docs/
	@pnpm check:docs

check-hygiene: ## Verify SPDX license metadata and scan for accidental secrets/paths
	@pnpm check:hygiene

check: ## Run standard verification checks (typecheck, test, docs, hygiene)
	@pnpm typecheck
	@pnpm test
	@pnpm check:docs
	@pnpm check:hygiene

clean: ## Clean local dev logs and PID files (.glassgate/dev)
	@rm -rf $(STATE_DIR)/*.log $(STATE_DIR)/*.pid
	@printf "Cleaned local dev logs and state in %s\n" "$(STATE_DIR)"
