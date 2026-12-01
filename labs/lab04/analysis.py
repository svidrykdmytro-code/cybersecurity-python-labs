"""Перевірка відповіді NVD та застосування правила варіанта.

Функції модуля працюють лише з переданими аргументами: не читають файлів
і змінних середовища, не виконують HTTP-запитів, нічого не друкують і не
змінюють отриманий payload.
"""

import math
from typing import Any

REJECTED_STATUS = "Rejected"

ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

# Варіант -> (поріг, поле cvssData, очікуване значення).
VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

_MISSING = object()


def _require_dict(value: Any, name: str) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    raise ValueError(f"Поле {name} має бути об'єктом")


def _require_list(value: Any, name: str) -> list[Any]:
    if isinstance(value, list):
        return value
    raise ValueError(f"Поле {name} має бути списком")


def _optional_text(container: dict[str, Any], key: str, name: str) -> str | None:
    """Повернути None для відсутнього поля або перевірений непорожній рядок."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле {name} має бути непорожнім рядком")
    return value


def _is_valid_score(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and 0 <= value <= 10


def _select_description(cve: dict[str, Any]) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = _require_list(cve["descriptions"], "cve.descriptions")
    selected = None
    for item in descriptions:
        item = _require_dict(item, "cve.descriptions[]")
        lang = item.get("lang")
        value = item.get("value")
        has_text_fields = isinstance(lang, str) and isinstance(value, str)
        if not has_text_fields:
            raise ValueError("Елемент descriptions має містити рядки lang і value")
        if selected is None and lang == "en" and value.strip():
            selected = value
    return selected


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибрати першу оцінку Primary або першу оцінку списку."""
    if "metrics" not in cve:
        return None
    metrics = _require_dict(cve["metrics"], "cve.metrics")
    if "cvssMetricV31" not in metrics:
        return None
    items = _require_list(metrics["cvssMetricV31"], "metrics.cvssMetricV31")
    if not items:
        return None
    for item in items:
        _require_dict(item, "metrics.cvssMetricV31[]")
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def _parse_metric(metric: dict[str, Any]) -> dict[str, Any]:
    cvss_data = _require_dict(metric.get("cvssData", _MISSING), "cvssData")
    score = cvss_data.get("baseScore", _MISSING)
    if not _is_valid_score(score):
        raise ValueError("cvssData.baseScore має бути скінченним числом від 0 до 10")
    version = _optional_text(cvss_data, "version", "cvssData.version")
    if version is not None and version != "3.1":
        raise ValueError("cvssData.version має дорівнювати '3.1'")
    return {
        "version": version,
        "score": score,
        "source": _optional_text(metric, "source", "source"),
        "vector": _optional_text(cvss_data, "vectorString", "cvssData.vectorString"),
        "cvss_data": dict(cvss_data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD і повернути внутрішній запис.

    Повертає None, якщо список vulnerabilities порожній. Інакше словник:

    - ``vuln_status``: рядок статусу NVD або None;
    - ``description``: перший непорожній англійський опис або None;
    - ``cvss``: None, якщо оцінку не аналізували (Rejected, відсутній
      статус) або оцінки v3.1 немає; інакше словник з ключами
      ``version``, ``score``, ``source``, ``vector`` і ``cvss_data``
      (поверхнева копія cvssData вибраної оцінки).

    Порушення структури спричиняє ValueError.
    """
    payload = _require_dict(payload, "відповідь")
    vulnerabilities = _require_list(
        payload.get("vulnerabilities", _MISSING), "vulnerabilities"
    )
    if len(vulnerabilities) > 1:
        raise ValueError(
            "Для точного ідентифікатора очікується не більше одного запису"
        )
    if not vulnerabilities:
        return None

    item = _require_dict(vulnerabilities[0], "vulnerabilities[0]")
    cve = _require_dict(item.get("cve", _MISSING), "cve")
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним ідентифікатором")

    status = _optional_text(cve, "vulnStatus", "cve.vulnStatus")
    record: dict[str, Any] = {
        "vuln_status": status,
        "description": _select_description(cve),
        "cvss": None,
    }
    if status is None or status == REJECTED_STATUS:
        return record

    metric = _select_metric(cve)
    if metric is not None:
        record["cvss"] = _parse_metric(metric)
    return record


def _rule_for(variant: Any) -> tuple[float, str, str]:
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise ValueError("Номер варіанта має бути цілим числом від 1 до 15")
    return VARIANT_RULES[variant]


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосувати правило варіанта і повернути словник звіту.

    Правило: score >= threshold і cvssData[field] == expected у тій самій
    вибраній оцінці. Недопустиме або null-значення поля варіанта
    спричиняє ValueError; відсутнє поле означає insufficient_data.
    """
    threshold, field, expected = _rule_for(variant)
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    status = record["vuln_status"]
    report["description"] = record["description"]
    report["vuln_status"] = status
    if status == REJECTED_STATUS:
        report["decision"] = "rejected"
        return report

    cvss = record["cvss"]
    if status is None or cvss is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = cvss["version"]
    report["score"] = cvss["score"]
    report["score_source"] = cvss["source"]
    report["vector"] = cvss["vector"]

    cvss_data = cvss["cvss_data"]
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"Недопустиме значення cvssData.{field}")
    report["observed"] = observed

    if cvss["score"] >= threshold and observed == expected:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
