.PHONY: lint format

lint:
	uv run --locked ruff check src tests
	uv run --locked ruff format --check src tests

format:
	uv run --locked ruff check --fix-only src tests
	uv run --locked ruff format src tests
