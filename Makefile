PYTHON ?= python

.PHONY: install test contract-test impact-test benchmark lint typecheck audit build demo

install:
	$(PYTHON) -m pip install -e '.[dev]'

test:
	pytest --cov=permitweave --cov-report=term-missing

contract-test:
	permitweave test-policy examples/policy.yml examples/policy-tests.yml --format json

impact-test:
	permitweave impact examples/policy.yml examples/policy-candidate.yml examples/impact-corpus.yml

benchmark:
	PYTHONPATH=src $(PYTHON) scripts/benchmark_policy.py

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
