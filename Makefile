.PHONY: build install check test clean

build:
	./scripts/build-app.sh

install:
	MACGATE_INSTALL=1 ./scripts/build-app.sh

check:
	swift build -c release
	swift test
	python3 -m py_compile clients/macgate_client.py clients/macgate_universal.py clients/test_camera_and_screen.py clients/test_ax_and_files.py clients/test_phase2.py clients/test_phase3.py clients/test_phase4.py clients/test_phase5_6.py
	python3 clients/test_phase5_6.py
	@for s in scripts/build-app.sh scripts/run-tests.sh scripts/macgate-bridge.sh scripts/macgate-sandbox-env.sh scripts/package-release.sh; do bash -n "$$s" || exit 1; done

test:
	./scripts/run-tests.sh
	uv run --project clients python clients/test_phase2.py
	uv run --project clients python clients/test_phase3.py
	uv run --project clients python clients/test_phase4.py

clean:
	rm -rf .build build dist
