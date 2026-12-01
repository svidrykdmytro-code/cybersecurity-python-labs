"""Модульні тести перевірки відповіді та правила варіанта 3.

Варіант 3: score >= 7.0 і privilegesRequired == "NONE".
"""

import copy
import math

import pytest

from labs.lab04 import analysis
from labs.lab04.tests.helpers import SAMPLE_CVE, cve_of, first_metric

VARIANT = 3


def decide(payload, variant=VARIANT):
    record = analysis.extract_record(payload, SAMPLE_CVE)
    return analysis.build_report(record, SAMPLE_CVE, variant)


# --- Межа порога -----------------------------------------------------------


@pytest.mark.parametrize(
    "score, expected",
    [
        (6.9, "other"),  # нижче порога
        (7.0, "review"),  # рівно на порозі: перевіряє >=, а не >
        (7.1, "review"),  # вище порога
        (10, "review"),  # верхня межа шкали, ціле число
    ],
)
def test_threshold_boundary_with_matching_field(payload, score, expected):
    first_metric(payload)["cvssData"]["baseScore"] = score
    report = decide(payload)
    assert report["decision"] == expected
    assert report["score"] == score
    assert report["observed"] == "NONE"


@pytest.mark.parametrize("privileges", ["LOW", "HIGH"])
def test_high_score_with_other_privileges_is_other(payload, privileges):
    first_metric(payload)["cvssData"]["privilegesRequired"] = privileges
    report = decide(payload)
    assert report["score"] == 9.8
    assert report["observed"] == privileges
    assert report["decision"] == "other"


def test_sample_full_report_for_variant_3(payload):
    assert decide(payload) == {
        "cve_id": "CVE-2099-10001",
        "variant": 3,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
        "observed": "NONE",
        "decision": "review",
    }


@pytest.mark.parametrize(
    "variant, expected",
    [(1, "review"), (7, "review"), (8, "other"), (15, "other")],
)
def test_sample_decision_for_other_variants(payload, variant, expected):
    assert decide(payload, variant)["decision"] == expected


# --- Стани not_found, rejected, insufficient_data --------------------------


def test_empty_vulnerabilities_is_not_found():
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    record = analysis.extract_record(payload, SAMPLE_CVE)
    assert record is None
    report = analysis.build_report(record, SAMPLE_CVE, VARIANT)
    assert report["decision"] == "not_found"
    assert report["cve_id"] == SAMPLE_CVE
    assert report["variant"] == 3
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "privilegesRequired",
        "expected": "NONE",
    }
    for key in (
        "description",
        "vuln_status",
        "cvss_version",
        "score",
        "score_source",
        "vector",
    ):
        assert report[key] is None
    assert report["observed"] is None


def test_rejected_ignores_high_score(payload):
    cve_of(payload)["vulnStatus"] = "Rejected"
    report = decide(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


def test_rejected_does_not_validate_broken_metrics(payload):
    cve_of(payload)["vulnStatus"] = "Rejected"
    cve_of(payload)["metrics"] = None
    assert decide(payload)["decision"] == "rejected"


def test_missing_status_is_insufficient_data(payload):
    del cve_of(payload)["vulnStatus"]
    report = decide(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize("remove", ["metrics", "cvssMetricV31", "empty_list"])
def test_missing_cvss_v31_is_insufficient_data(payload, remove):
    cve = cve_of(payload)
    if remove == "metrics":
        del cve["metrics"]
    elif remove == "cvssMetricV31":
        cve["metrics"] = {"cvssMetricV2": [{"cvssData": {"baseScore": 10.0}}]}
    else:
        cve["metrics"]["cvssMetricV31"] = []
    report = decide(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_variant_field_is_insufficient_data(payload):
    del first_metric(payload)["cvssData"]["privilegesRequired"]
    report = decide(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


# --- Помилки даних ---------------------------------------------------------


@pytest.mark.parametrize("value", [None, "none", "ADJACENT_NETWORK", 0, ["NONE"]])
def test_invalid_variant_field_raises(payload, value):
    first_metric(payload)["cvssData"]["privilegesRequired"] = value
    record = analysis.extract_record(payload, SAMPLE_CVE)
    with pytest.raises(ValueError):
        analysis.build_report(record, SAMPLE_CVE, VARIANT)


@pytest.mark.parametrize("score", ["9.8", True, None, -0.1, 10.1, math.inf, math.nan])
def test_invalid_base_score_raises(payload, score):
    first_metric(payload)["cvssData"]["baseScore"] = score
    with pytest.raises(ValueError):
        analysis.extract_record(payload, SAMPLE_CVE)


def test_missing_base_score_raises(payload):
    del first_metric(payload)["cvssData"]["baseScore"]
    with pytest.raises(ValueError):
        analysis.extract_record(payload, SAMPLE_CVE)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.__setitem__("vulnerabilities", None),
        lambda p: p.pop("vulnerabilities"),
        lambda p: p["vulnerabilities"].append(copy.deepcopy(p["vulnerabilities"][0])),
        lambda p: p["vulnerabilities"][0].__setitem__("cve", "text"),
        lambda p: cve_of(p).__setitem__("id", "CVE-2099-99999"),
        lambda p: cve_of(p).__setitem__("vulnStatus", ""),
        lambda p: cve_of(p).__setitem__("descriptions", "text"),
        lambda p: cve_of(p).__setitem__("metrics", None),
        lambda p: cve_of(p)["metrics"].__setitem__("cvssMetricV31", None),
        lambda p: cve_of(p)["metrics"].__setitem__("cvssMetricV31", ["text"]),
        lambda p: first_metric(p).__setitem__("cvssData", None),
        lambda p: first_metric(p)["cvssData"].__setitem__("version", "3.0"),
        lambda p: first_metric(p)["cvssData"].__setitem__("vectorString", ""),
        lambda p: first_metric(p).__setitem__("source", 5),
    ],
    ids=[
        "vulnerabilities-null",
        "vulnerabilities-missing",
        "two-records",
        "cve-not-dict",
        "id-mismatch",
        "empty-status",
        "descriptions-not-list",
        "metrics-null",
        "cvssMetricV31-null",
        "metric-not-dict",
        "cvssData-null",
        "version-3.0",
        "empty-vector",
        "source-not-string",
    ],
)
def test_broken_structure_raises(payload, mutate):
    mutate(payload)
    with pytest.raises(ValueError):
        analysis.extract_record(payload, SAMPLE_CVE)


def test_payload_must_be_dict():
    with pytest.raises(ValueError):
        analysis.extract_record([], SAMPLE_CVE)


@pytest.mark.parametrize("variant", [0, 16, True, "3", 3.0])
def test_invalid_variant_number_raises(payload, variant):
    record = analysis.extract_record(payload, SAMPLE_CVE)
    with pytest.raises(ValueError):
        analysis.build_report(record, SAMPLE_CVE, variant)


# --- Вибір оцінки й опису --------------------------------------------------


def make_metric(source, metric_type, score, privileges):
    return {
        "source": source,
        "type": metric_type,
        "cvssData": {
            "version": "3.1",
            "baseScore": score,
            "privilegesRequired": privileges,
        },
    }


def test_primary_has_priority_over_earlier_secondary(payload):
    cve_of(payload)["metrics"]["cvssMetricV31"] = [
        make_metric("vendor@example.com", "Secondary", 9.9, "NONE"),
        make_metric("nvd@nist.gov", "Primary", 6.5, "NONE"),
        make_metric("other@example.com", "Primary", 9.0, "NONE"),
    ]
    report = decide(payload)
    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 6.5
    assert report["vector"] is None
    assert report["decision"] == "other"


def test_without_primary_first_metric_is_selected(payload):
    cve_of(payload)["metrics"]["cvssMetricV31"] = [
        make_metric("first@example.com", "Secondary", 7.5, "NONE"),
        make_metric("second@example.com", "Secondary", 5.0, "HIGH"),
    ]
    report = decide(payload)
    assert report["score_source"] == "first@example.com"
    assert report["observed"] == "NONE"
    assert report["decision"] == "review"


def test_score_and_field_come_from_same_metric(payload):
    cve_of(payload)["metrics"]["cvssMetricV31"] = [
        make_metric("a@example.com", "Secondary", 9.0, "NONE"),
        make_metric("nvd@nist.gov", "Primary", 9.0, "HIGH"),
    ]
    report = decide(payload)
    assert report["observed"] == "HIGH"
    assert report["decision"] == "other"


def test_optional_report_fields_absent_are_null(payload):
    metric = first_metric(payload)
    del metric["source"]
    del metric["cvssData"]["version"]
    del metric["cvssData"]["vectorString"]
    report = decide(payload)
    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["decision"] == "review"


def test_first_non_empty_english_description_selected(payload):
    cve_of(payload)["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "English text"},
        {"lang": "en", "value": "Second text"},
    ]
    assert decide(payload)["description"] == "English text"


def test_without_english_description_is_null(payload):
    cve_of(payload)["descriptions"] = [{"lang": "es", "value": "Descripción"}]
    assert decide(payload)["description"] is None


def test_functions_do_not_modify_payload(payload):
    original = copy.deepcopy(payload)
    decide(payload)
    assert payload == original
