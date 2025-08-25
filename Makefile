.PHONY: help install test lint format clean docker

help:
	@echo "Available commands:"
	@echo "  install     Install package and dependencies"
	@echo "  test        Run tests"
	@echo "  lint        Run linting checks"
	@echo "  format      Format code with black"
	@echo "  clean       Clean build artifacts"
	@echo "  docker      Build Docker image"

install:
	pip install -e .[cloud,dev]

test:
	pytest tests/ -v --cov=env_validator

lint:
	flake8 env_validator --max-line-length=100
	mypy env_validator

format:
	black env_validator tests
	isort env_validator tests

clean:
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info/
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -name "*.pyc" -delete

docker:
	docker build -t env-validator:latest .

docker-test:
	docker run --rm env-validator:latest --help

release:
	python -m build
	twine check dist/*
