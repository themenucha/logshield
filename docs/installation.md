# Installation

Requires Python 3.10 or newer. No runtime dependencies.

```bash
pip install git+https://github.com/themenucha/logshield.git
```

A PyPI release under the name `logshield-py` is planned but deferred; until then, install from GitHub as above.

From a source checkout:

```bash
pip install .
pip install -e ".[dev]"   # contributors: pytest, ruff, mypy, build
```

Verify: `python -c "from logshield import LogShield; print(LogShield().redact('password=x12345'))"`
