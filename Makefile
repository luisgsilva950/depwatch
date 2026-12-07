.PHONY: lint format gui-smoke

lint:
	uv run --locked python scripts/check-profiles
	uv run --locked ruff check src tests
	uv run --locked ruff format --check src tests

format:
	uv run --locked ruff check --fix-only src tests
	uv run --locked ruff format src tests

gui-smoke:
	@test "$$(uname -s)" = Darwin && test "$$(stat -f %Su /dev/console)" = "$$(id -un)" || { echo 'Run from a logged-in macOS desktop session.' >&2; exit 1; }
	DEPWATCH_TEST_MENUBAR=1 uv run --locked python -m unittest discover -v -s tests -p 'test_menubar.py'
	DEPWATCH_TEST_MENUBAR=1 uv run --locked python -m unittest discover -v -s tests -p 'test_menu_settings.py'
