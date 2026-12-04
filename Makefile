PYTHON ?= .venv/bin/python
SCA ?= .venv/bin/sca

.PHONY: setup install test coverage lint typecheck check doctor tui report clean

setup:
	./setup.sh

install:
	python3 -m venv --system-site-packages .venv
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest

coverage:
	$(PYTHON) -m pytest --cov=sim_analyzer --cov-report=term-missing --cov-report=html --cov-report=xml

lint:
	$(PYTHON) -m ruff check src tests

typecheck:
	$(PYTHON) -m mypy src

check: lint typecheck test

doctor:
	$(SCA) doctor

tui:
	$(SCA) tui

report:
	$(SCA) report generate --format markdown --output reports/latest.md

clean:
	rm -rf .pytest_cache .ruff_cache .mypy_cache htmlcov .coverage coverage.xml
