# formauth — build it, test it, tag it, all from here.
#
#   make help
#
# Overridable on every invocation, e.g.
#   make build IMAGE_REPO=formauth
#   make run PORT=9000 COOKIE_DOMAIN=example.test
#   make creds PASSWORD='something-long'
#   make release                       # tests must pass first
#   make build PLATFORM=linux/amd64    # cross-build without touching the daemon default

SHELL := /bin/bash
.DEFAULT_GOAL := help

# -- knobs -----------------------------------------------------------------
IMAGE_REPO     ?= formauth
IMAGE          ?= $(IMAGE_REPO):local
CONTAINER      ?= formauth-local
PORT           ?= 8080
SMOKE_PORT     ?= 18099
COOKIE_DOMAIN  ?=
DOCKER         ?= docker
COMPOSE_FILE   ?= docker-compose.yml
COMPOSE        := $(DOCKER) compose -f $(COMPOSE_FILE)
PLATFORM       ?=
PASSWORD       ?=
USER_NAME      ?= admin
HTPASSWD       ?= dev/htpasswd
SECRET         ?= dev/secret
CADDY_IMAGE    ?= caddy:2.11.2-alpine
VENV           ?= .venv

# -- derived ---------------------------------------------------------------
# One source of truth: pyproject.toml. A test asserts it matches
# formauth.__version__, so the code, the repo tag and the image tag cannot drift.
VERSION  ?= $(shell sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)
REVISION ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
CREATED  ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
SOURCE   ?= https://github.com/peterwwillis/formauth

VERSION_TAG := $(IMAGE_REPO):$(VERSION)
GIT_TAG     := v$(VERSION)

PLATFORM_FLAG := $(if $(PLATFORM),--platform $(PLATFORM),)
BUILD_ARGS    := --build-arg VERSION=$(VERSION) \
                 --build-arg REVISION=$(REVISION) \
                 --build-arg CREATED=$(CREATED) \
                 --build-arg SOURCE=$(SOURCE)
BUILD_TAGS    := -t $(IMAGE) -t $(VERSION_TAG)

# Prefer the project venv when it exists, so targets work whether or not the
# caller remembered to activate it.
PY            ?= $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,python3)

.PHONY: help version build rebuild image-info run stop logs health shell creds check-creds \
        up down venv test lint fmt typecheck docs docs-check audit e2e smoke-image \
        check tag release clean clean-all

help: ## Show this help
	@printf '\nformauth %s (%s)\n\ntargets:\n\n' '$(VERSION)' '$(REVISION)'
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@printf '\n  image      %s and %s\n' '$(IMAGE)' '$(VERSION_TAG)'
	@printf '  git tag    %s\n' '$(GIT_TAG)'
	@printf '  creds      %s (missing until "make creds PASSWORD=...")\n\n' '$(HTPASSWD)'

version: ## Print the version, the tags it maps to, and check the code agrees
	@printf 'version  %s\nrevision %s\nimage    %s\nrelease  %s\ngit tag  %s\n' \
		'$(VERSION)' '$(REVISION)' '$(IMAGE)' '$(VERSION_TAG)' '$(GIT_TAG)'
	@PYTHONPATH=src $(PY) -c "import pathlib, tomllib, formauth; \
v = tomllib.loads(pathlib.Path('pyproject.toml').read_text())['project']['version']; \
assert v == formauth.__version__, f'pyproject {v} != formauth.__version__ {formauth.__version__}'; \
print('pyproject, package and Makefile agree on ' + v)"

# -- image -----------------------------------------------------------------
build: ## Build and version-tag the container image for this machine
	$(DOCKER) build $(PLATFORM_FLAG) $(BUILD_ARGS) $(BUILD_TAGS) .
	@echo "built $(IMAGE) and $(VERSION_TAG)"

rebuild: ## Build again from scratch (no layer cache)
	$(DOCKER) build $(PLATFORM_FLAG) --no-cache $(BUILD_ARGS) $(BUILD_TAGS) .

image-info: ## Show the built image's size, entrypoint, health check and labels
	@$(DOCKER) image inspect $(VERSION_TAG) --format \
		'size={{.Size}}  entrypoint={{json .Config.Entrypoint}}  health={{json .Config.Healthcheck.Test}}'
	@$(DOCKER) image inspect $(VERSION_TAG) --format '{{json .Config.Labels}}'

# -- run locally -----------------------------------------------------------
check-creds:
	@test -f $(HTPASSWD) || { printf 'missing %s — run: make creds PASSWORD=...\n' '$(HTPASSWD)'; exit 1; }
	@test -f $(SECRET) || { printf 'missing %s — run: make creds PASSWORD=...\n' '$(SECRET)'; exit 1; }

creds: ## Create the local credential + signing key files (PASSWORD=...)
	@test -n '$(PASSWORD)' || { printf 'usage: make creds PASSWORD=%s\n' "'something-long'"; exit 1; }
	@mkdir -p $(dir $(HTPASSWD)) $(dir $(SECRET))
	@hash=$$($(DOCKER) run --rm $(CADDY_IMAGE) caddy hash-password --plaintext '$(PASSWORD)'); \
	 printf '%s:%s\n' '$(USER_NAME)' "$$hash" > $(HTPASSWD); \
	 chmod 600 $(HTPASSWD); \
	 echo "wrote $(HTPASSWD) (user: $(USER_NAME))"
	@head -c 48 /dev/urandom | base64 > $(SECRET)
	@chmod 600 $(SECRET)
	@echo "wrote $(SECRET) (48 random bytes)"

run: build check-creds ## Run the image on a loopback port
	@$(DOCKER) rm -f $(CONTAINER) >/dev/null 2>&1 || true
	$(DOCKER) run -d --name $(CONTAINER) \
		-p 127.0.0.1:$(PORT):8080 \
		-e FORMAUTH_COOKIE_DOMAIN='$(COOKIE_DOMAIN)' \
		--mount "type=bind,src=$(abspath $(HTPASSWD)),dst=/run/formauth/htpasswd,readonly" \
		--mount "type=bind,src=$(abspath $(SECRET)),dst=/run/formauth/secret,readonly" \
		$(VERSION_TAG) >/dev/null
	@printf '\n  gate    http://127.0.0.1:%s/check   (401 + the login form)\n' '$(PORT)'
	@printf '  health  http://127.0.0.1:%s/healthz (200 ok)\n' '$(PORT)'
	@printf '  user    %s   password: whatever you passed to "make creds"\n\n' '$(USER_NAME)'

stop: ## Stop and remove the local container
	-$(DOCKER) rm -f $(CONTAINER) >/dev/null 2>&1 || true

logs: ## Follow the container log
	$(DOCKER) logs -f $(CONTAINER)

health: ## Run the image's own health check against the container
	$(DOCKER) exec $(CONTAINER) python3 -m formauth --healthcheck && echo healthy

shell: ## Open a shell in the running container
	$(DOCKER) exec -it $(CONTAINER) sh

# -- compose harness -------------------------------------------------------
up: check-creds ## Start the sample compose stack (builds the image)
	$(COMPOSE) up -d --build

down: ## Stop the sample compose stack
	$(COMPOSE) down --volumes --remove-orphans

# -- development -----------------------------------------------------------
venv: ## Create .venv and install the package with dev extras
	python3 -m venv $(VENV)
	$(VENV)/bin/python -m pip install --upgrade pip
	$(VENV)/bin/python -m pip install -e '.[dev]'

test: ## Run the test suite
	$(PY) -m pytest

lint: ## Lint and check formatting
	$(PY) -m ruff check .
	$(PY) -m ruff format --check .

fmt: ## Apply safe fixes and formatting
	$(PY) -m ruff check --fix .
	$(PY) -m ruff format .

typecheck: ## Type check the package
	$(PY) -m mypy src

docs: ## Regenerate docs/CONFIGURATION.md from the code
	$(PY) scripts/gen-config-table.py

docs-check: ## Fail if the generated docs are stale
	$(PY) scripts/gen-config-table.py --check

audit: ## Audit the runtime dependencies the image ships
	@$(PY) -m pip_audit --progress-spinner off -r <($(PY) scripts/runtime-deps.py)

e2e: ## Real Caddy + real container + toy backend (needs Docker)
	./e2e/run.sh

smoke-image: build ## Run the built image on a scratch config and prove it serves
	@scripts/smoke-image.sh $(VERSION_TAG) $(CADDY_IMAGE) $(SMOKE_PORT)

check: lint typecheck docs-check test ## Everything CI gates on, except e2e

# -- release ---------------------------------------------------------------
tag: ## Create the annotated version tag for the current commit
	@test -z "$$(git status --porcelain)" || { echo "working tree is dirty: commit first"; exit 1; }
	@if git rev-parse -q --verify "refs/tags/$(GIT_TAG)" >/dev/null; then \
		tagged=$$(git rev-parse '$(GIT_TAG)^{commit}'); head=$$(git rev-parse HEAD); \
		if [ "$$tagged" = "$$head" ]; then \
			echo "$(GIT_TAG) already tags HEAD ($$(git rev-parse --short HEAD))"; \
		else \
			echo "$(GIT_TAG) already exists at $$(echo $$tagged | cut -c1-12), not HEAD"; \
			echo "bump the version in pyproject.toml, or move the tag deliberately"; \
			exit 1; \
		fi; \
	else \
		git tag -a "$(GIT_TAG)" -m "formauth $(VERSION)"; \
		echo "tagged $$(git rev-parse --short HEAD) as $(GIT_TAG)"; \
	fi

release: check e2e smoke-image tag ## Tests must pass, then the image is version-tagged and the repo tagged
	@printf '\nreleased locally:\n  image  %s\n  image  %s\n  tag    %s\n\n' '$(VERSION_TAG)' '$(IMAGE)' '$(GIT_TAG)'
	@printf 'nothing was pushed: there is no remote yet.\n  git push origin main --follow-tags\n  # registry publication is .github/workflows/release.yml, on a tag push\n\n'

# -- housekeeping ----------------------------------------------------------
clean: stop ## Remove the images and local caches
	-$(DOCKER) rmi $(IMAGE) $(VERSION_TAG) >/dev/null 2>&1 || true
	rm -rf .pytest_cache .ruff_cache .mypy_cache .smoke build dist
	rm -rf src/*.egg-info
	find . -path ./$(VENV) -prune -o -name __pycache__ -type d -print0 | xargs -0r rm -rf

clean-all: clean ## Also remove .venv
	rm -rf $(VENV)
