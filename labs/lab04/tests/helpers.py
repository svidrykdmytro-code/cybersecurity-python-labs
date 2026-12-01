"""Допоміжні константи й функції для тестів."""

from pathlib import Path
from typing import Any

SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"
SAMPLE_CVE = "CVE-2099-10001"


def cve_of(payload: dict[str, Any]) -> dict[str, Any]:
    return payload["vulnerabilities"][0]["cve"]


def first_metric(payload: dict[str, Any]) -> dict[str, Any]:
    return cve_of(payload)["metrics"]["cvssMetricV31"][0]
