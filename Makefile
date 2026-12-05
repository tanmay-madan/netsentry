.PHONY: install data train test run docker

install:   ## install everything
	pip install -r requirements-dev.txt

data:      ## download NSL-KDD (~22 MB)
	PYTHONPATH=src python -m netsentry.data

train: data  ## compare 4 models, train production model, write reports/
	PYTHONPATH=src python -m netsentry.train

test:      ## run the test suite
	python -m pytest -q

run:       ## dashboard on http://localhost:8000
	PYTHONPATH=src uvicorn netsentry.api:app --reload --app-dir src

docker:    ## build and run on http://localhost:7860
	docker build -t netsentry . && docker run --rm -p 7860:7860 netsentry
