# Glassgate central Makefile
# Modular task definitions live under mk/*.mk

SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

ROOT_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
STATE_DIR := $(ROOT_DIR)/.glassgate/dev

# Auto-detect Compose env file (.env.docker.local preferred over .env)
DOCKER_ENV_FILE ?= $(if $(wildcard $(ROOT_DIR)/.env.docker.local),.env.docker.local,.env)
PROD_ENV_FILE   ?= .env

COMPOSE_BASE := docker compose --env-file $(DOCKER_ENV_FILE) -f $(ROOT_DIR)/compose.yaml
COMPOSE_DEV  := $(COMPOSE_BASE) -f $(ROOT_DIR)/compose.dev.yaml

# Dev ports (respect .env.docker.local host ports when present, else defaults avoiding :4000/:5432)
DEV_DB_PORT       ?= 5435
DEV_EXECUTOR_PORT ?= 4002
DEV_FIREWALL_PORT ?= 8090
DEV_API_PORT      ?= $(or $(shell awk -F= '/^GLASSGATE_API_HOST_PORT=/{print $$2}' $(DOCKER_ENV_FILE) 2>/dev/null | tail -n1),4100)
DEV_WEB_PORT      ?= $(or $(shell awk -F= '/^GLASSGATE_WEB_HOST_PORT=/{print $$2}' $(DOCKER_ENV_FILE) 2>/dev/null | tail -n1),3100)

include mk/dev.mk
include mk/docker.mk
include mk/db.mk
include mk/test.mk

.PHONY: help
help: ## Show available targets
	@printf "\033[1mGlassgate Control Plane — Make Targets\033[0m\n\n"
	@printf "\033[36mActive config:\033[0m env=%s  web=:%s  api=:%s  executor=:%s  db=:%s  firewall=:%s\n\n" \
		"$(DOCKER_ENV_FILE)" "$(DEV_WEB_PORT)" "$(DEV_API_PORT)" "$(DEV_EXECUTOR_PORT)" "$(DEV_DB_PORT)" "$(DEV_FIREWALL_PORT)"
	@awk 'BEGIN {FS = ":.*## "} \
		/^# --- / { h = substr($$0, 7); sub(/ ---$$/, "", h); printf "\n\033[1m%s\033[0m\n", h } \
		/^[a-zA-Z0-9_.-]+:.*?## / { printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2 }' \
		$(MAKEFILE_LIST)
	@printf "\n"
