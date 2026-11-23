.PHONY: install data

install:   ## install everything
	pip install -r requirements.txt

data:      ## download NSL-KDD (~22 MB)
	PYTHONPATH=src python -m netsentry.data
