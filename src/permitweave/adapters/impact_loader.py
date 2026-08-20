from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from permitweave.domain.impact import ImpactCorpus

MAX_IMPACT_BYTES = 4 * 1024 * 1024


def load_impact_corpus(path: Path) -> ImpactCorpus:
    if not path.is_file():
        raise ValueError("IMPACT_CORPUS_FILE_NOT_FOUND")
    if path.stat().st_size > MAX_IMPACT_BYTES:
        raise ValueError("IMPACT_CORPUS_TOO_LARGE")
    try:
        text = path.read_text(encoding="utf-8")
        raw: Any = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
        return ImpactCorpus.model_validate(raw)
    except (OSError, json.JSONDecodeError, TypeError, ValueError, yaml.YAMLError) as exc:
        raise ValueError("IMPACT_CORPUS_INVALID") from exc
