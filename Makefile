# TCPDump_Project - convenience targets
# Everything works without make; these targets just wrap the scripts.

PREFIX  ?= $(HOME)/.local
PYTHON  ?= python3
SHELL   := /bin/bash

.PHONY: help install dry-run-install uninstall test lint version demo

help:
	@echo "TCPDump_Project $(shell cat VERSION 2>/dev/null || echo unknown)"
	@echo ""
	@echo "Targets:"
	@echo "  make install            Install into PREFIX (default: ~/.local)"
	@echo "  make dry-run-install    Preview the installation for PREFIX"
	@echo "  make uninstall          Remove the installation (captures are kept)"
	@echo "  make test               Run the full test suite (shell, web, analyzer)"
	@echo "  make lint               shellcheck + python compile + node --check"
	@echo "  make version            Print the project version"
	@echo "  make demo               Serve the browser sandbox at http://localhost:8000/ (needs python3)"
	@echo ""
	@echo "Options: make install PREFIX=/custom/prefix"

install:
	./scripts/install.sh --prefix "$(PREFIX)"

dry-run-install:
	./scripts/install.sh --prefix "$(PREFIX)" --dry-run

uninstall:
	./scripts/uninstall.sh --prefix "$(PREFIX)"

version:
	@cat VERSION

# tests/test_scripts.sh already runs the menu, web dashboard and analyzer suites.
test:
	bash tests/test_scripts.sh

lint:
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck src/logger.sh src/menu.sh scripts/*.sh tests/test_scripts.sh .devcontainer/*.sh; \
	else \
		echo "[lint] shellcheck not found; running bash -n instead"; \
		for f in src/logger.sh src/menu.sh scripts/*.sh tests/test_scripts.sh .devcontainer/*.sh; do \
			bash -n "$$f" || exit 1; \
		done; \
	fi
	$(PYTHON) -m py_compile src/web_dashboard.py src/analyzer.py tests/fake_logger.py tests/test_web_dashboard.py tests/test_analyzer.py
	@if command -v node >/dev/null 2>&1; then \
		for f in demo/*.js; do node --check "$$f" || exit 1; done; \
	else \
		echo "[lint] node not found; skipping demo syntax check"; \
	fi
	@echo "[lint] ok"

demo:
	$(PYTHON) -m http.server 8000 --directory demo
