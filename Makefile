.PHONY: help install test lint typecheck check dry-run plan tree ui docker-config docker-build docker-up docker-down manual manpage release-check release-export clean

PYTHON ?= python3
CLI := $(PYTHON) -m dlm_network.main

help:
	@echo "dlm-network – Verfügbare Make-Targets:"
	@echo "  make install         CLI-Wrapper in ~/.local/bin/dlm-network (+ dlm-Alias) installieren"
	@echo "  make test            Vollständige pytest-Testsuite ausführen"
	@echo "  make lint            Ruff-Lint (Korrektheit: F/E9) ausführen"
	@echo "  make typecheck       Mypy-Typprüfung (informativ) ausführen"
	@echo "  make check           Systemabhängigkeiten & target.yaml prüfen"
	@echo "  make tree            Adaptiven Entscheidungsbaum (31 Zweige) anzeigen"
	@echo "  make plan            Aktuelles Environment klassifizieren (--plan-only)"
	@echo "  make dry-run         Sichere Dry-Run-Simulation ohne Netzwerkänderung"
	@echo "  make ui              Interaktive WebUI lokal auf 127.0.0.1:8787 starten"
	@echo "  make docker-config   Docker-Compose-Konfiguration validieren"
	@echo "  make docker-build    Docker-Images (API + Engine) bauen"
	@echo "  make docker-up       Interactive Suite Stack per Docker Compose starten"
	@echo "  make docker-down     Interactive Suite Stack stoppen"
	@echo "  make manual          PDF-Manual (docs/dlm-network_manual.pdf) aktualisieren"
	@echo "  make manpage         Linux-Manpage (docs/man/dlm-network.1) prüfen & anzeigen"
	@echo "  make release-check   GitHub-Hygiene- & Secret-/Leak-Scan ausführen"
	@echo "  make release-export  Sauberen GitHub-Release-Ordner & Tarball in dist/ erzeugen"
	@echo "  make clean           Temporäre __pycache__- & .pytest_cache-Ordner löschen"

install:
	./scripts/install.sh

test:
	$(PYTHON) -m pytest -v

lint:
	$(PYTHON) -m ruff check src tests

typecheck:
	$(PYTHON) -m mypy src

check:
	PYTHONPATH=src $(CLI) check-deps

tree:
	PYTHONPATH=src $(CLI) auto --show-tree

plan:
	PYTHONPATH=src $(CLI) auto --plan-only

dry-run:
	PYTHONPATH=src $(CLI) run --dry-run --no-pdf

ui:
	PYTHONPATH=src $(CLI) ui --host 127.0.0.1 --port 8787

docker-config:
	docker compose config -q && echo "docker-compose.yml OK"

docker-build:
	docker compose --profile engine build

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down

manual:
	$(PYTHON) scripts/build_manual_pdf.py

manpage:
	man -l docs/man/dlm-network.1

release-check:
	$(PYTHON) scripts/check_release_hygiene.py --allow-home-paths

release-export:
	./scripts/export_public_release.sh

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	rm -rf .pytest_cache build dist *.egg-info src/*.egg-info
