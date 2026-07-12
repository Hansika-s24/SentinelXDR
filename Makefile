.PHONY: install test lint run up down

SERVICES := normalization intel enrichment correlation incident soar ai-analyst

install:
	pip install -e libs/sentinel_core
	@for s in $(SERVICES); do pip install -e "services/$$s[dev]"; done

test:
	@for s in $(SERVICES); do \
		echo "== $$s =="; \
		(cd services/$$s && python -m pytest -q) || exit 1; \
	done

lint:
	ruff check libs services

run:
	cd services/normalization && uvicorn normalization.main:app --reload --port 8001

up:
	docker compose up --build

down:
	docker compose down -v
