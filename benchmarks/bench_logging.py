"""Reproducible logging benchmarks. Run: python benchmarks/bench_logging.py"""

import io
import logging
import platform
import statistics
import time

from logshield import LogShield

N = 5000


def bench(fn, repeats: int = 3) -> float:
    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        times.append((time.perf_counter() - start) / N * 1e6)  # us per call
    return statistics.median(times)


def main() -> None:
    stream = io.StringIO()
    logger = logging.getLogger("bench")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers = [logging.StreamHandler(stream)]

    print(f"Python {platform.python_version()} on {platform.system()} {platform.machine()}")
    print(f"{'scenario':<45} {'us/log':>8}")
    print("-" * 55)
    print(f"{'stdlib clean':<45} {bench(lambda: logger.info('ordinary message')):8.2f}")
    shield = LogShield()
    shield.install()
    try:
        print(f"{'logshield clean':<45} {bench(lambda: logger.info('ordinary message')):8.2f}")

        def sensitive() -> None:
            logger.info("password=%s email=%s", "SuperSecret123", "john@example.com")

        print(f"{'logshield sensitive':<45} {bench(sensitive):8.2f}")
        payload = {"username": "john", "password": "SuperSecret123", "tags": ["a", "b"]}

        def structured() -> None:
            logger.info("data %s", payload)

        print(f"{'logshield structured dict':<45} {bench(structured):8.2f}")
    finally:
        shield.uninstall()


if __name__ == "__main__":
    main()
