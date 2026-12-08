SHELL := /bin/bash
.PHONY: setup lock dev up down logs docs-endpoints docs-check test test-integration test-e2e test-all cov lint fmt typecheck audit load-test load-smoke bench backup restore clean

BACKUP_DIR := backups
TIMESTAMP := $(shell date +%Y%m%d-%H%M%S)

setup:
	@if [ ! -f .env ]; then cp .env.example .env && echo "Created .env from .env.example; replace placeholder secrets before starting."; fi
	uv sync --group dev --group test

lock:
	uv lock --check || uv lock

dev:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build

up:
	docker compose up -d --build --wait

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

docs-endpoints:
	uv run python scripts/generate_docs.py --print

docs-check:
	uv run python scripts/generate_docs.py --check

test:
	uv run pytest -v

test-integration:
	uv run pytest -m integration -v

test-e2e:
	E2E_TRUSTED_PROXY=true uv run pytest -m e2e -v

test-all:
	uv run pytest -m "" -v

cov:
	uv run pytest -n 4 --cov --cov-report=term-missing --cov-report=xml --cov-fail-under=75

lint:
	uv run ruff check . && uv run ruff format --check .

fmt:
	uv run ruff format . && uv run ruff check --fix .

typecheck:
	uv run mypy shared gateway tests load

audit:
	uv export --frozen --no-emit-project --all-extras --no-hashes -o /tmp/locked-reqs.txt
	uv run pip-audit -r /tmp/locked-reqs.txt

load-test:
	uv run --group load locust -f load/locustfile.py --host http://127.0.0.1:5050

load-smoke:
	mkdir -p logs
	LOCUST_SCENARIO=steady_state uv run --isolated --group load locust -f load/locustfile.py --host http://127.0.0.1:5050 --headless -u 10 -r 5 -t 20s --csv logs/locust-smoke --html logs/locust-smoke.html

bench:
	uv run python scripts/bench_gateway.py

backup:
	mkdir -p $(BACKUP_DIR)
	docker compose exec -T mongodb sh -c 'mongodump --username "$$MONGO_INITDB_ROOT_USERNAME" --password "$$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --archive --gzip' > "$(BACKUP_DIR)/mongo-$(TIMESTAMP).archive.gz"
	@echo "Saved backup to $(BACKUP_DIR)/mongo-$(TIMESTAMP).archive.gz"

restore:
	@test -n "$(FILE)" || (echo "Usage: make restore FILE=backups/mongo-<timestamp>.archive.gz" && exit 1)
	docker compose exec -T mongodb sh -c 'mongorestore --username "$$MONGO_INITDB_ROOT_USERNAME" --password "$$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --archive --gzip --drop' < "$(FILE)"

clean:
	docker compose down -v --remove-orphans
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage coverage.xml logs/locust-*
