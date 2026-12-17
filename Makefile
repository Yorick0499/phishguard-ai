.PHONY: setup lint typecheck test sec-scan ingest prepare train eval up down clean

VENV := .venv
PY := $(VENV)/bin/python
PIP := $(VENV)/bin/pip

setup:
	@python3 -m venv $(VENV)
	@$(PIP) install -q --upgrade pip
	@$(PIP) install -q -e packages/phishguard_core
	@$(PIP) install -q -r requirements-dev.txt
	@echo "Python environment ready in $(VENV)"

lint:
	@$(VENV)/bin/ruff check packages services ml tests
	@$(VENV)/bin/ruff format --check packages services ml tests

typecheck:
	@PYTHONPATH=. $(VENV)/bin/mypy packages/phishguard_core/src services/api/app services/worker_enrichment/worker services/sandbox/app

test:
	@PYTHONPATH=. $(VENV)/bin/pytest tests

sec-scan:
	@$(VENV)/bin/bandit -q -r packages/phishguard_core/src services/api/app services/worker_enrichment/worker services/sandbox/app -c pyproject.toml -ll
	@$(VENV)/bin/ruff check --select S packages services ml
	@PYTHONPATH=. $(VENV)/bin/pytest tests/security -q
	@echo "Security scan passed."

ingest:
	@$(PY) ml/pipelines/ingest_feeds.py

prepare:
	@$(PY) ml/pipelines/prepare_data.py

train:
	@$(PY) ml/pipelines/train_benchmark.py

eval:
	@$(PY) ml/pipelines/evaluate.py

up:
	@docker compose -f infra/docker-compose.yml up -d --build

down:
	@docker compose -f infra/docker-compose.yml down

clean:
	@rm -rf .pytest_cache .mypy_cache .ruff_cache .logs/*
