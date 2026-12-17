.PHONY: test lint migrations-check check up worker down

# The tests need Postgres (the vault log's append-only trigger, and the worker's row and advisory
# locks), so `test` starts the compose database first. AWS is mocked in-process by moto, and tests
# can't reach real AWS (tests/conftest.py).
test:
	docker compose up -d --wait db
	uv run pytest

lint:
	uv run ruff check .
	uv run ruff format --check .

migrations-check:
	docker compose up -d --wait db
	VAULT_ENVIRONMENT=local uv run python manage.py makemigrations --check --dry-run

check: lint migrations-check test

# Starts db and moto, then runs the vault image once: migrations, then the self-check.
up:
	docker compose up -d --wait db moto
	docker compose run --rm --build vault

# After `make up`: runs the action worker in the foreground until stopped (Ctrl-C).
worker:
	docker compose --profile worker up --build worker

down:
	docker compose --profile worker down
