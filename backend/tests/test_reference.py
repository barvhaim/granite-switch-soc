from __future__ import annotations

from datetime import UTC

import pytest

from app import reference


def metrics(vector: str) -> dict[str, str]:
    return dict(part.split(":") for part in vector.split("/"))


@pytest.mark.parametrize(
    ("vector", "score", "severity"),
    [
        # Scores from NVD for real CVEs, and the specification's edge cases.
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),  # CVE-2024-3400
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
        ("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8, "High"),  # CVE-2023-4863
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"),  # a reflected XSS
        ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5, "Medium"),
        ("AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 2.0, "Low"),
        ("AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0, "None"),
        ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9, "Critical"),
    ],
)
def test_base_score_matches_the_specification(vector, score, severity):
    out = reference.cvss(metrics(vector))
    assert out["score"] == score
    assert out["severity"] == severity
    assert out["vector"] == "CVSS:3.1/" + vector


def test_roundup_is_exact():
    assert reference.roundup(4.02) == 4.1
    assert reference.roundup(4.0) == 4.0


def test_unknown_metric_value_raises():
    with pytest.raises(KeyError):
        reference.cvss(metrics("AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))


def test_names_for_ids():
    sub = reference.technique("t1003.001")
    assert sub == {
        "id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "known": True,
        "tactics": [{"id": "TA0006", "name": "Credential Access", "known": True}],
    }
    assert reference.technique("T9999")["known"] is False
    assert reference.tactic("TA0002")["name"] == "Execution"
    assert reference.cwe("CWE-79")["name"].startswith("Improper Neutralization of Input")
    assert reference.cwe("CWE-0")["known"] is False


def test_fresh_moves_the_queue_to_now_keeping_its_gaps():
    from datetime import datetime

    from app.main import fresh

    alerts = [
        {"id": "a", "time": "2026-01-01T08:00:00Z"},
        {"id": "b", "time": "2026-01-01T06:30:00Z"},
        {"id": "c"},
    ]
    out = fresh(alerts, now=datetime(2026, 12, 21, 12, 0, tzinfo=UTC))
    assert out[0]["time"] == "2026-12-21T11:54:00Z"
    assert out[1]["time"] == "2026-12-21T10:24:00Z"
    assert out[2] == {"id": "c"}
    assert alerts[0]["time"] == "2026-01-01T08:00:00Z"
