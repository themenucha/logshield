# Contributing

1. Create a venv: `python -m venv .venv && source .venv/bin/activate`
2. Install dev tools: `pip install -e ".[dev]"`
3. Run checks before submitting:

```bash
pytest --cov=logshield
ruff check logshield tests
ruff format --check logshield tests
mypy logshield
python -m build
```

Guidelines: no new runtime dependencies without discussion; type hints on public APIs; never use real credentials in tests (use obviously fake values); add tests for every behaviour change; keep detection conservative (false positives erode trust).
