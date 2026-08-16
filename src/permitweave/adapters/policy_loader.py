from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from permitweave.domain.models import PolicyDocument

MAX_POLICY_BYTES = 512 * 1024


def load_policy(path: Path) -> PolicyDocument:
    if not path.is_file():
        raise ValueError("POLICY_FILE_NOT_FOUND")
    if path.stat().st_size > MAX_POLICY_BYTES:
        raise ValueError("POLICY_TOO_LARGE")
    try:
        raw: Any = (
            json.loads(path.read_text(encoding="utf-8"))
            if path.suffix == ".json"
            else yaml.safe_load(path.read_text(encoding="utf-8"))
        )
        return PolicyDocument.model_validate(raw)
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        raise ValueError("POLICY_INVALID") from exc
