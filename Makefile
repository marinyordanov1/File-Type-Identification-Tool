PYTHON ?= python3

.PHONY: install test samples demo

install:
	$(PYTHON) -m pip install -e .

test:
	$(PYTHON) -m unittest discover -s tests -v

samples:
	$(PYTHON) tools/generate_samples.py

demo:
	$(PYTHON) -m file_type_id samples/suspicious --json reports/sample-report.json --csv reports/sample-report.csv
