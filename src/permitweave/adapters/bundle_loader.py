from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from permitweave.domain.signing import SignedPolicyBundle

MAX_BUNDLE_BYTES = 1024 * 1024


def load_bundle(path: Path) -> SignedPolicyBundle:
    if not path.is_file():
        raise ValueError("BUNDLE_FILE_NOT_FOUND")
    if path.stat().st_size > MAX_BUNDLE_BYTES:
        raise ValueError("BUNDLE_TOO_LARGE")
    try:
        raw: Any = json.loads(path.read_text(encoding="utf-8"))
        return SignedPolicyBundle.model_validate(raw)
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ValueError("BUNDLE_INVALID") from exc
