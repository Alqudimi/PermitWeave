from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from permitweave.domain.contracts import ContractTestReport
from permitweave.domain.evidence import EvidencePack

MAX_EVIDENCE_BYTES = 2 * 1024 * 1024
MAX_RECEIPT_BYTES = 8 * 1024 * 1024


def load_contract_report(path: Path) -> ContractTestReport:
    raw = _load_json(path, MAX_EVIDENCE_BYTES, "CONTRACT_REPORT")
    try:
        return ContractTestReport.model_validate(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("CONTRACT_REPORT_INVALID") from exc


def load_evidence_pack(path: Path) -> EvidencePack:
    raw = _load_json(path, MAX_EVIDENCE_BYTES, "EVIDENCE")
    try:
        return EvidencePack.model_validate(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("EVIDENCE_INVALID") from exc


def load_receipts(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise ValueError("RECEIPTS_FILE_NOT_FOUND")
    if path.stat().st_size > MAX_RECEIPT_BYTES:
        raise ValueError("RECEIPTS_TOO_LARGE")
    try:
        with path.open(encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]
    except (OSError, json.JSONDecodeError, TypeError) as exc:
        raise ValueError("RECEIPTS_INVALID") from exc


def _load_json(path: Path, maximum: int, kind: str) -> Any:
    if not path.is_file():
        raise ValueError(f"{kind}_FILE_NOT_FOUND")
    if path.stat().st_size > maximum:
        raise ValueError(f"{kind}_TOO_LARGE")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError) as exc:
        raise ValueError(f"{kind}_INVALID") from exc
