# --- Docker Compose (Self-Hosting & Source Builds) ---

.PHONY: init-env docker-up docker-build docker-pull docker-restart docker-rebuild docker-down docker-ps docker-logs prod-up ghcr-up ghcr-prod-up

COMPOSE_BUILD := $(COMPOSE_BASE) -f $(ROOT_DIR)/compose.build.yaml

init-env: ## Create .env from .env.example with generated random secrets
	@bash $(ROOT_DIR)/scripts/init-env.sh

docker-pull: ## Pull prebuilt container images from GHCR
	@$(COMPOSE_BASE) pull

docker-up: ## Pull prebuilt GHCR images and start full stack (fastest self-host)
	@$(MAKE) --no-print-directory dev-down >/dev/null 2>&1 || true
	@GLASSGATE_ENV_FILE="$(ROOT_DIR)/$(DOCKER_ENV_FILE)" bash $(ROOT_DIR)/scripts/init-env.sh
	@$(COMPOSE_BASE) up -d

docker-build: ## Build containers from local source and start full stack
	@$(MAKE) --no-print-directory dev-down >/dev/null 2>&1 || true
	@$(COMPOSE_BUILD) up -d --build

docker-restart: ## Restart Docker containers (optional: SVC=api)
	@$(COMPOSE_BASE) restart $(SVC)

docker-rebuild: ## Rebuild and recreate Docker containers from source (optional: SVC=api)
	@$(COMPOSE_BUILD) up -d --build $(SVC)

docker-down: ## Stop and remove Docker Compose containers (keeps volumes)
	@$(COMPOSE_BASE) down

docker-ps: ## Show Docker Compose service status
	@$(COMPOSE_BASE) ps

docker-logs: ## Tail Docker Compose logs (optional: SVC=api)
	@$(COMPOSE_BASE) logs -f --tail=100 $(SVC)

prod-up: ## Start production Compose stack with automatic Caddy HTTPS (--profile tls)
	@GLASSGATE_ENV_FILE="$(ROOT_DIR)/$(PROD_ENV_FILE)" bash $(ROOT_DIR)/scripts/init-env.sh
	@docker compose --env-file $(PROD_ENV_FILE) -f $(ROOT_DIR)/compose.yaml --profile tls up -d

ghcr-up: docker-up ## Alias for docker-up (uses prebuilt GHCR images)
ghcr-prod-up: prod-up ## Alias for prod-up (uses prebuilt GHCR images + Caddy HTTPS)
