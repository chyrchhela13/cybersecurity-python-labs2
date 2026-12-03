from copy import deepcopy

import pytest

from labs.lab04 import analysis

CVE_ID = "CVE-2099-10001"


def make_report(payload):
    record = analysis.extract_record(payload, CVE_ID)
    return analysis.build_report(record, CVE_ID, 6)


@pytest.mark.parametrize(
    "score, impact, expected",
    [
        (6.9, "HIGH", "other"),
        (7.0, "HIGH", "review"),
        (7.1, "HIGH", "review"),
        (9.8, "LOW", "other"),
        (9.8, "NONE", "other"),
    ],
)
def test_variant_rule(payload, score, impact, expected):
    data = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    data["cvssData"]["baseScore"] = score
    data["cvssData"]["integrityImpact"] = impact

    assert make_report(payload)["decision"] == expected


def test_not_found():
    report = make_report({"vulnerabilities": []})

    assert report["decision"] == "not_found"
    assert report["score"] is None
    assert report["observed"] is None


def test_rejected_skips_metrics(payload):
    cve = payload["vulnerabilities"][0]["cve"]
    cve["vulnStatus"] = "Rejected"
    cve["metrics"] = None

    report = make_report(payload)

    assert report["decision"] == "rejected"
    assert report["score"] is None
    assert report["description"] is not None


@pytest.mark.parametrize(
    "missing",
    ["status", "metrics", "cvssMetricV31", "score_list", "integrityImpact"],
)
def test_missing_data(payload, missing):
    cve = payload["vulnerabilities"][0]["cve"]

    if missing == "status":
        del cve["vulnStatus"]
    elif missing == "metrics":
        del cve["metrics"]
    elif missing == "cvssMetricV31":
        del cve["metrics"]["cvssMetricV31"]
    elif missing == "score_list":
        cve["metrics"]["cvssMetricV31"] = []
    else:
        data = cve["metrics"]["cvssMetricV31"][0]["cvssData"]
        del data["integrityImpact"]

    assert make_report(payload)["decision"] == "insufficient_data"


@pytest.mark.parametrize("impact", [None, "MEDIUM", 1, True])
def test_invalid_impact(payload, impact):
    data = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    data["cvssData"]["integrityImpact"] = impact

    with pytest.raises(analysis.DataError):
        make_report(payload)


@pytest.mark.parametrize(
    "score",
    [-1, 10.1, "9.8", True, None, float("nan"), float("inf")],
)
def test_invalid_score(payload, score):
    data = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    data["cvssData"]["baseScore"] = score

    with pytest.raises(analysis.DataError):
        make_report(payload)


def test_primary_has_priority(payload):
    cve = payload["vulnerabilities"][0]["cve"]
    primary = cve["metrics"]["cvssMetricV31"][0]
    secondary = deepcopy(primary)
    secondary["type"] = "Secondary"
    secondary["cvssData"]["baseScore"] = 2.0
    cve["metrics"]["cvssMetricV31"] = [secondary, primary]

    report = make_report(payload)

    assert report["score"] == 9.8
    assert report["decision"] == "review"


def test_first_metric_without_primary(payload):
    cve = payload["vulnerabilities"][0]["cve"]
    first = cve["metrics"]["cvssMetricV31"][0]
    first["type"] = "Secondary"
    first["cvssData"]["baseScore"] = 6.0

    second = deepcopy(first)
    second["cvssData"]["baseScore"] = 9.8
    cve["metrics"]["cvssMetricV31"] = [first, second]

    report = make_report(payload)

    assert report["score"] == 6.0
    assert report["decision"] == "other"


@pytest.mark.parametrize(
    "invalid",
    [
        [],
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": [{}, {}]},
        {"vulnerabilities": [{"cve": None}]},
        {"vulnerabilities": [{"cve": {"id": "CVE-2099-99999"}}]},
    ],
)
def test_invalid_response(invalid):
    with pytest.raises(analysis.DataError):
        analysis.extract_record(invalid, CVE_ID)


def test_payload_is_not_modified(payload):
    original = deepcopy(payload)

    make_report(payload)

    assert payload == original
