from __future__ import annotations

import json
from pathlib import Path

import yaml

from permitweave.domain.contracts import PolicyTestSuite

MAX_SUITE_BYTES = 512 * 1024


def load_contract_suite(path: Path) -> PolicyTestSuite:
    if not path.is_file():
        raise ValueError("TEST_SUITE_FILE_NOT_FOUND")
    if path.stat().st_size > MAX_SUITE_BYTES:
        raise ValueError("TEST_SUITE_TOO_LARGE")
    try:
        text = path.read_text(encoding="utf-8")
        raw = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
        return PolicyTestSuite.model_validate(raw)
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        raise ValueError("TEST_SUITE_INVALID") from exc
