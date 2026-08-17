from __future__ import annotations

import statistics
import time
from pathlib import Path

from permitweave.adapters.policy_loader import load_policy
from permitweave.application.engine import compile_policy
from permitweave.application.service import evaluate
from permitweave.domain.models import ToolCallRequest

ROOT = Path(__file__).parents[1]


def main() -> None:
    policy = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    request = ToolCallRequest(
        request_id="benchmark",
        actor="developer-agent",
        tool="read_repository",
        arguments={"path": "README.md"},
        capabilities=frozenset({"repo:read"}),
        correlation_id="benchmark",
    )
    warmup = 100
    samples = 1000
    for _ in range(warmup):
        evaluate(policy, request)
    timings: list[float] = []
    for _ in range(samples):
        start = time.perf_counter_ns()
        evaluate(policy, request)
        timings.append((time.perf_counter_ns() - start) / 1_000_000)
    print(f"samples={samples}")
    print(f"median_ms={statistics.median(timings):.4f}")
    print(f"p95_ms={statistics.quantiles(timings, n=20)[18]:.4f}")
    print(f"max_ms={max(timings):.4f}")


if __name__ == "__main__":
    main()
