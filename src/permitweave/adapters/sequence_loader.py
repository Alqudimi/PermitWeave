from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from permitweave.domain.sequences import SessionSequence

MAX_SEQUENCE_BYTES = 4 * 1024 * 1024


def load_sequence(path: Path) -> SessionSequence:
    if not path.is_file():
        raise ValueError("SEQUENCE_FILE_NOT_FOUND")
    if path.stat().st_size > MAX_SEQUENCE_BYTES:
        raise ValueError("SEQUENCE_TOO_LARGE")
    try:
        text = path.read_text(encoding="utf-8")
        raw: Any = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
        return SessionSequence.model_validate(raw)
    except (OSError, json.JSONDecodeError, TypeError, ValueError, yaml.YAMLError) as exc:
        raise ValueError("SEQUENCE_INVALID") from exc
