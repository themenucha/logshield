# Installation

Requires Python 3.10 or newer. No runtime dependencies.

```bash
pip install logshield-py
```

From a source checkout:

```bash
pip install .
pip install -e ".[dev]"   # contributors: pytest, ruff, mypy, build
```

Verify: `python -c "from logshield import LogShield; print(LogShield().redact('password=x12345'))"`
