PYTHON ?= python

.PHONY: install test lint typecheck audit build demo

install:
	$(PYTHON) -m pip install -e '.[dev]'

test:
	pytest --cov=permitweave --cov-report=term-missing

lint:
	ruff check .
	ruff format --check .

typecheck:
	mypy src

audit:
	pip-audit

build:
	$(PYTHON) -m build

demo:
	permitweave validate examples/policy.yml
	permitweave decide examples/policy.yml examples/read-request.json
