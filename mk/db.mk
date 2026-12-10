# --- Database ---

.PHONY: db-migrate db-seed db-psql

db-migrate: ## Run SQL migrations & sync least-privilege DB roles on dev Postgres
	@set -a; \
	[ -f "$(ROOT_DIR)/.env" ] && . "$(ROOT_DIR)/.env"; \
	[ -f "$(ROOT_DIR)/$(DOCKER_ENV_FILE)" ] && . "$(ROOT_DIR)/$(DOCKER_ENV_FILE)"; \
	set +a; \
	DATABASE_URL="postgresql://$${POSTGRES_USER:-glassgate_owner}:$${POSTGRES_PASSWORD}@127.0.0.1:$(DEV_DB_PORT)/$${POSTGRES_DB:-glassgate}" \
	GLASSGATE_DB_EXECUTOR_PASSWORD="$${GLASSGATE_DB_EXECUTOR_PASSWORD:-$$POSTGRES_PASSWORD}" \
	GLASSGATE_DB_APP_PASSWORD="$${GLASSGATE_DB_APP_PASSWORD:-$$POSTGRES_PASSWORD}" \
	GLASSGATE_DB_WORKER_PASSWORD="$${GLASSGATE_DB_WORKER_PASSWORD:-$$POSTGRES_PASSWORD}" \
	pnpm db:migrate

db-seed: ## Seed synthetic demo workspace into dev Postgres
	@set -a; \
	[ -f "$(ROOT_DIR)/.env" ] && . "$(ROOT_DIR)/.env"; \
	[ -f "$(ROOT_DIR)/$(DOCKER_ENV_FILE)" ] && . "$(ROOT_DIR)/$(DOCKER_ENV_FILE)"; \
	set +a; \
	DATABASE_URL="postgresql://$${POSTGRES_USER:-glassgate_owner}:$${POSTGRES_PASSWORD}@127.0.0.1:$(DEV_DB_PORT)/$${POSTGRES_DB:-glassgate}" \
	pnpm db:seed

db-psql: ## Open interactive psql shell on dev Postgres
	@set -a; \
	[ -f "$(ROOT_DIR)/.env" ] && . "$(ROOT_DIR)/.env"; \
	[ -f "$(ROOT_DIR)/$(DOCKER_ENV_FILE)" ] && . "$(ROOT_DIR)/$(DOCKER_ENV_FILE)"; \
	set +a; \
	PGPASSWORD="$$POSTGRES_PASSWORD" psql -h 127.0.0.1 -p $(DEV_DB_PORT) -U "$${POSTGRES_USER:-glassgate_owner}" -d "$${POSTGRES_DB:-glassgate}"
