.PHONY: setup lint typecheck test sec-scan ingest prepare train eval collect-layer-c train-tier2 up down clean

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
	@PYTHONPATH=. $(VENV)/bin/mypy packages/phishguard_core/src services/api/app services/worker_enrichment/worker services/sandbox/app services/egress_proxy/app

test:
	@PYTHONPATH=. $(VENV)/bin/pytest tests

sec-scan:
	@$(VENV)/bin/bandit -q -r packages/phishguard_core/src services/api/app services/worker_enrichment/worker services/sandbox/app services/egress_proxy/app -c pyproject.toml -ll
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

collect-layer-c:
	@PYTHONPATH=. $(PY) ml/pipelines/collect_enrichment_dataset.py --input-parquet ml/data/processed/oot_holdout.parquet

train-tier2:
	@PYTHONPATH=. $(PY) ml/pipelines/train_tier2_real.py

up:
	@for svc in api sandbox-egress-proxy sandbox web; do docker compose --env-file .env -f infra/docker-compose.yml build $$svc || exit 1; done
	@docker compose --env-file .env -f infra/docker-compose.yml up -d

down:
	@docker compose --env-file .env -f infra/docker-compose.yml down

clean:
	@rm -rf .pytest_cache .mypy_cache .ruff_cache .logs/*
