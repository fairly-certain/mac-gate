.PHONY: build install check test clean

build:
	./scripts/build-app.sh

install:
	MACGATE_INSTALL=1 ./scripts/build-app.sh

check:
	swift build
	swift test
	python3 -m py_compile clients/macgate_client.py clients/macgate_universal.py clients/test_camera_and_screen.py clients/test_ax_and_files.py clients/test_phase2.py clients/test_phase3.py clients/test_phase4.py clients/test_phase5_6.py
	python3 clients/test_phase5_6.py
	@if command -v ruff >/dev/null 2>&1; then \
		ruff check clients/; \
	elif [ "$${REQUIRE_LINT:-0}" = "1" ]; then \
		echo "error: ruff is required when REQUIRE_LINT=1" >&2; exit 1; \
	else \
		echo "warn: ruff not found on PATH; skipping ruff check clients/" >&2; \
	fi
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck scripts/*.sh; \
	elif [ "$${REQUIRE_LINT:-0}" = "1" ]; then \
		echo "error: shellcheck is required when REQUIRE_LINT=1" >&2; exit 1; \
	else \
		echo "warn: shellcheck not found on PATH; skipping shellcheck scripts/*.sh" >&2; \
	fi

test:
	./scripts/run-tests.sh
	uv run --project clients python clients/test_phase2.py
	uv run --project clients python clients/test_phase3.py
	uv run --project clients python clients/test_phase4.py

clean:
	rm -rf .build build dist
