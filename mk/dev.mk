# --- Local Development (Hot Reload) ---

.PHONY: dev-env dev-infra dev-up dev-down dev-restart dev-status dev-logs dev dev-firewall

dev-env: ## Ensure local dev env file exists (never overwrites existing .env/.env.docker.local)
	@if [ ! -f "$(ROOT_DIR)/$(DOCKER_ENV_FILE)" ]; then \
		printf "Generating %s with random local dev secrets...\n" "$(DOCKER_ENV_FILE)"; \
		{ \
			printf "POSTGRES_DB=glassgate\n"; \
			printf "POSTGRES_USER=glassgate_owner\n"; \
			printf "POSTGRES_PASSWORD=%s\n" "$$(openssl rand -hex 24)"; \
			printf "GLASSGATE_ROOT_WRAPPING_KEY=%s\n" "$$(openssl rand -hex 32)"; \
			printf "GLASSGATE_EXECUTOR_AUTH_TOKEN=%s\n" "$$(openssl rand -hex 32)"; \
			printf "GLASSGATE_API_HOST_PORT=%s\n" "$(DEV_API_PORT)"; \
			printf "GLASSGATE_WEB_HOST_PORT=%s\n" "$(DEV_WEB_PORT)"; \
			printf "GLASSGATE_PUBLIC_URL=http://localhost:%s\n" "$(DEV_API_PORT)"; \
			printf "GLASSGATE_WEB_ORIGIN=http://localhost:%s\n" "$(DEV_WEB_PORT)"; \
			printf "GLASSGATE_RP_ID=localhost\n"; \
		} > "$(ROOT_DIR)/$(DOCKER_ENV_FILE)"; \
		chmod 600 "$(ROOT_DIR)/$(DOCKER_ENV_FILE)"; \
	fi

dev-infra: dev-env ## Start Docker Postgres (:5435) & ensure Firewall sidecar is up; stop Docker app containers
	@$(COMPOSE_BASE) stop web api executor worker >/dev/null 2>&1 || true
	@GLASSGATE_DB_HOST_PORT=$(DEV_DB_PORT) $(COMPOSE_DEV) up -d postgres
	@printf "Waiting for Postgres on 127.0.0.1:%s..." "$(DEV_DB_PORT)"
	@for i in $$(seq 1 30); do \
		if $(COMPOSE_DEV) exec -T postgres pg_isready -U $${POSTGRES_USER:-glassgate_owner} -d $${POSTGRES_DB:-glassgate} >/dev/null 2>&1; then \
			printf " ready\n"; \
			break; \
		fi; \
		sleep 1; \
		if [ "$$i" -eq 30 ]; then printf " timed out\n"; exit 1; fi; \
	done
	@if curl -fsS "http://127.0.0.1:$(DEV_FIREWALL_PORT)/healthz" >/dev/null 2>&1; then \
		printf "Firewall sidecar already healthy on http://127.0.0.1:%s\n" "$(DEV_FIREWALL_PORT)"; \
	else \
		GLASSGATE_DB_HOST_PORT=$(DEV_DB_PORT) GLASSGATE_FIREWALL_HOST_PORT=8091 $(COMPOSE_DEV) up -d firewall; \
		printf "Firewall sidecar started in Docker on http://127.0.0.1:8091\n"; \
	fi

dev: dev-infra db-migrate ## Run local hot-reload stack in foreground (Ctrl+C stops all)
	@pnpm build
	@set -a; \
	[ -f "$(ROOT_DIR)/.env" ] && . "$(ROOT_DIR)/.env"; \
	[ -f "$(ROOT_DIR)/$(DOCKER_ENV_FILE)" ] && . "$(ROOT_DIR)/$(DOCKER_ENV_FILE)"; \
	set +a; \
	FIREWALL_URL="http://127.0.0.1:$(DEV_FIREWALL_PORT)"; \
	curl -fsS "$$FIREWALL_URL/healthz" >/dev/null 2>&1 || FIREWALL_URL="http://127.0.0.1:8091"; \
	PG_USER="$${POSTGRES_USER:-glassgate_owner}"; \
	PG_DB="$${POSTGRES_DB:-glassgate}"; \
	trap 'kill 0' EXIT INT TERM; \
	EXECUTOR_HOST=127.0.0.1 EXECUTOR_PORT=$(DEV_EXECUTOR_PORT) \
		DATABASE_URL="postgresql://glassgate_executor_login:$${GLASSGATE_DB_EXECUTOR_PASSWORD:-$$POSTGRES_PASSWORD}@127.0.0.1:$(DEV_DB_PORT)/$$PG_DB" \
		pnpm --filter @glassgate/executor dev & \
	env -u GLASSGATE_ROOT_WRAPPING_KEY -u GLASSGATE_ROOT_WRAPPING_KEYS -u GLASSGATE_ROOT_WRAPPING_KEY_FILE -u GLASSGATE_ROOT_WRAPPING_KEYS_FILE \
		NODE_ENV=development API_HOST=0.0.0.0 API_PORT=$(DEV_API_PORT) \
		GLASSGATE_PUBLIC_URL="http://localhost:$(DEV_API_PORT)" \
		GLASSGATE_WEB_ORIGIN="http://localhost:$(DEV_WEB_PORT)" \
		GLASSGATE_RP_ID=localhost GLASSGATE_DEV_AUTH=true \
		GLASSGATE_EXECUTOR_URL="http://127.0.0.1:$(DEV_EXECUTOR_PORT)" \
		GLASSGATE_FIREWALL_SIDECAR_URL="$$FIREWALL_URL" \
		DATABASE_URL="postgresql://glassgate_api_login:$${GLASSGATE_DB_APP_PASSWORD:-$$POSTGRES_PASSWORD}@127.0.0.1:$(DEV_DB_PORT)/$$PG_DB" \
		pnpm --filter @glassgate/api dev & \
	env -u GLASSGATE_ROOT_WRAPPING_KEY -u GLASSGATE_ROOT_WRAPPING_KEYS -u GLASSGATE_ROOT_WRAPPING_KEY_FILE -u GLASSGATE_ROOT_WRAPPING_KEYS_FILE -u GLASSGATE_EXECUTOR_AUTH_TOKEN \
		NODE_ENV=development \
		DATABASE_URL="postgresql://glassgate_worker_login:$${GLASSGATE_DB_WORKER_PASSWORD:-$$POSTGRES_PASSWORD}@127.0.0.1:$(DEV_DB_PORT)/$$PG_DB" \
		pnpm --filter @glassgate/worker dev & \
	env -u GLASSGATE_ROOT_WRAPPING_KEY -u GLASSGATE_ROOT_WRAPPING_KEYS -u GLASSGATE_ROOT_WRAPPING_KEY_FILE -u GLASSGATE_ROOT_WRAPPING_KEYS_FILE -u GLASSGATE_EXECUTOR_AUTH_TOKEN \
		NODE_ENV=development \
		GLASSGATE_API_URL="http://localhost:$(DEV_API_PORT)" \
		NEXT_PUBLIC_API_URL="http://localhost:$(DEV_API_PORT)" \
		GLASSGATE_DEV_AUTH=true \
		pnpm --filter @glassgate/web exec next dev --port $(DEV_WEB_PORT) & \
	wait

dev-up: dev-infra db-migrate ## Start local hot-reload stack in background (.glassgate/dev/)
	@pnpm build
	@$(MAKE) --no-print-directory dev-down >/dev/null 2>&1 || true
	@mkdir -p "$(STATE_DIR)"
	@set -a; \
	[ -f "$(ROOT_DIR)/.env" ] && . "$(ROOT_DIR)/.env"; \
	[ -f "$(ROOT_DIR)/$(DOCKER_ENV_FILE)" ] && . "$(ROOT_DIR)/$(DOCKER_ENV_FILE)"; \
	set +a; \
	FIREWALL_URL="http://127.0.0.1:$(DEV_FIREWALL_PORT)"; \
	curl -fsS "$$FIREWALL_URL/healthz" >/dev/null 2>&1 || FIREWALL_URL="http://127.0.0.1:8091"; \
	PG_DB="$${POSTGRES_DB:-glassgate}"; \
	nohup env NODE_ENV=development EXECUTOR_HOST=127.0.0.1 EXECUTOR_PORT=$(DEV_EXECUTOR_PORT) \
		DATABASE_URL="postgresql://glassgate_executor_login:$${GLASSGATE_DB_EXECUTOR_PASSWORD:-$$POSTGRES_PASSWORD}@127.0.0.1:$(DEV_DB_PORT)/$$PG_DB" \
		pnpm --filter @glassgate/executor dev >"$(STATE_DIR)/executor.log" 2>&1 < /dev/null & \
	echo $$! > "$(STATE_DIR)/executor.pid"; \
	nohup env -u GLASSGATE_ROOT_WRAPPING_KEY -u GLASSGATE_ROOT_WRAPPING_KEYS -u GLASSGATE_ROOT_WRAPPING_KEY_FILE -u GLASSGATE_ROOT_WRAPPING_KEYS_FILE \
		NODE_ENV=development API_HOST=0.0.0.0 API_PORT=$(DEV_API_PORT) \
		GLASSGATE_PUBLIC_URL="http://localhost:$(DEV_API_PORT)" \
		GLASSGATE_WEB_ORIGIN="http://localhost:$(DEV_WEB_PORT)" \
		GLASSGATE_RP_ID=localhost GLASSGATE_DEV_AUTH=true \
		GLASSGATE_EXECUTOR_URL="http://127.0.0.1:$(DEV_EXECUTOR_PORT)" \
		GLASSGATE_FIREWALL_SIDECAR_URL="$$FIREWALL_URL" \
		DATABASE_URL="postgresql://glassgate_api_login:$${GLASSGATE_DB_APP_PASSWORD:-$$POSTGRES_PASSWORD}@127.0.0.1:$(DEV_DB_PORT)/$$PG_DB" \
		pnpm --filter @glassgate/api dev >"$(STATE_DIR)/api.log" 2>&1 < /dev/null & \
	echo $$! > "$(STATE_DIR)/api.pid"; \
	nohup env -u GLASSGATE_ROOT_WRAPPING_KEY -u GLASSGATE_ROOT_WRAPPING_KEYS -u GLASSGATE_ROOT_WRAPPING_KEY_FILE -u GLASSGATE_ROOT_WRAPPING_KEYS_FILE -u GLASSGATE_EXECUTOR_AUTH_TOKEN \
		NODE_ENV=development \
		DATABASE_URL="postgresql://glassgate_worker_login:$${GLASSGATE_DB_WORKER_PASSWORD:-$$POSTGRES_PASSWORD}@127.0.0.1:$(DEV_DB_PORT)/$$PG_DB" \
		pnpm --filter @glassgate/worker dev >"$(STATE_DIR)/worker.log" 2>&1 < /dev/null & \
	echo $$! > "$(STATE_DIR)/worker.pid"; \
	nohup env -u GLASSGATE_ROOT_WRAPPING_KEY -u GLASSGATE_ROOT_WRAPPING_KEYS -u GLASSGATE_ROOT_WRAPPING_KEY_FILE -u GLASSGATE_ROOT_WRAPPING_KEYS_FILE -u GLASSGATE_EXECUTOR_AUTH_TOKEN \
		NODE_ENV=development \
		GLASSGATE_API_URL="http://localhost:$(DEV_API_PORT)" \
		NEXT_PUBLIC_API_URL="http://localhost:$(DEV_API_PORT)" \
		GLASSGATE_DEV_AUTH=true \
		pnpm --filter @glassgate/web exec next dev --port $(DEV_WEB_PORT) >"$(STATE_DIR)/web.log" 2>&1 < /dev/null & \
	echo $$! > "$(STATE_DIR)/web.pid"
	@printf "Waiting for local dev services..."
	@for i in $$(seq 1 40); do \
		if curl -fsS "http://127.0.0.1:$(DEV_EXECUTOR_PORT)/healthz" >/dev/null 2>&1 \
			&& curl -fsS "http://127.0.0.1:$(DEV_API_PORT)/readyz" >/dev/null 2>&1 \
			&& curl -fsS "http://127.0.0.1:$(DEV_WEB_PORT)/api/runtime-config" >/dev/null 2>&1; then \
			printf " ready!\n"; \
			break; \
		fi; \
		sleep 1; \
		if [ "$$i" -eq 40 ]; then \
			printf " timed out (check 'make dev-logs')\n"; \
			exit 1; \
		fi; \
	done
	@$(MAKE) --no-print-directory dev-status

dev-down: ## Stop background local dev processes
	@for svc in web api worker executor; do \
		pidfile="$(STATE_DIR)/$$svc.pid"; \
		if [ -f "$$pidfile" ]; then \
			pid=$$(cat "$$pidfile"); \
			if [ -n "$$pid" ] && kill -0 "$$pid" 2>/dev/null; then \
				pkill -TERM -P "$$pid" 2>/dev/null || true; \
				kill -TERM "$$pid" 2>/dev/null || true; \
				printf "Stopped %s (pid %s)\n" "$$svc" "$$pid"; \
			fi; \
			rm -f "$$pidfile"; \
		fi; \
	done

dev-restart: dev-down dev-up ## Restart background local dev processes

dev-status: ## Show status & URLs of local dev processes
	@printf "\n\033[1mLocal Dev Services:\033[0m\n"
	@for svc in executor api worker web; do \
		pidfile="$(STATE_DIR)/$$svc.pid"; \
		if [ -f "$$pidfile" ] && kill -0 "$$(cat "$$pidfile")" 2>/dev/null; then \
			printf "  %-10s \033[32mrunning\033[0m (pid %s)\n" "$$svc" "$$(cat "$$pidfile")"; \
		else \
			printf "  %-10s \033[31mstopped\033[0m\n" "$$svc"; \
		fi; \
	done
	@printf "\n\033[1mEndpoints:\033[0m\n"
	@printf "  Web Cockpit : http://localhost:%s\n" "$(DEV_WEB_PORT)"
	@printf "  Control API : http://localhost:%s (/readyz, /mcp)\n" "$(DEV_API_PORT)"
	@printf "  Executor    : http://127.0.0.1:%s (/healthz)\n" "$(DEV_EXECUTOR_PORT)"
	@printf "  Postgres    : postgresql://127.0.0.1:%s/glassgate\n" "$(DEV_DB_PORT)"
	@if curl -fsS "http://127.0.0.1:$(DEV_FIREWALL_PORT)/healthz" >/dev/null 2>&1; then \
		printf "  Firewall    : http://127.0.0.1:%s (healthy)\n" "$(DEV_FIREWALL_PORT)"; \
	elif curl -fsS "http://127.0.0.1:8091/healthz" >/dev/null 2>&1; then \
		printf "  Firewall    : http://127.0.0.1:8091 (Docker, healthy)\n"; \
	else \
		printf "  Firewall    : not running (heuristics/DLP only)\n"; \
	fi
	@printf "  Logs        : %s/*.log\n\n" "$(STATE_DIR)"

dev-logs: ## Tail logs from background local dev processes
	@tail -n 50 -f "$(STATE_DIR)"/*.log

dev-firewall: ## Run the Python ONNX firewall sidecar natively on 127.0.0.1:8090
	@pnpm dev:firewall
