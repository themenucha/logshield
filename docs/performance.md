# Performance

Design choices: all regexes compiled once at import/construction; disabled categories short-circuit; a disabled shield returns inputs untouched; structured redaction makes a single traversal with an explicit depth cap; no threads, I/O or allocation-heavy logging of its own.

Run the benchmark (records environment + medians; do not quote numbers without re-running on your hardware):

```bash
python benchmarks/bench_logging.py
```

It compares: (1) stdlib logging, (2) LogShield with clean messages, (3) LogShield with sensitive messages, (4) structured dict logging. Expect small-but-nonzero overhead for (2)–(4); LogShield does not claim zero overhead. If logging is hot, prefer lazy `%s` args (supported) and keep `max_depth` modest for very wide payloads.
