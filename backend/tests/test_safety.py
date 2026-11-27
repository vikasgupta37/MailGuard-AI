import base64
from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.app import store
from backend.app.analysis import assess
from backend.app.config import ROOT, data, MAX_BYTES
from backend.app.models import Assessment
from backend.app.parser import lookup_domain, normalize, site, parse_email

A = "/api/v1/analyses"
EXPECTED = data("evaluation/expected_results.json")


@pytest.mark.parametrize("case", EXPECTED)
def test_labeled_scenario(api, case):
    expected = EXPECTED[case]
    res = api.post(A, json={"scenario": case})
    if expected["verdict"] == "invalid":
        assert res.status_code == 422
        return
    assert res.status_code == 201, res.text
    report = Assessment.model_validate(res.json())
    assert report.verdict == expected["verdict"]
    assert set(expected["indicators"]) <= {
        i.indicator_id.split("/")[0] for i in report.indicators
    }
    assert api.get(f"{A}/{report.analysis_id}/report").json()["report"] == res.json()


def test_invalid_input(api):
    for payload, code in [
        ({"raw": ""}, 422),
        ({"raw": "hello"}, 422),
        ({"filename": "demo.exe", "file": "abc"}, 415),
        ({"filename": "../demo.eml", "file": "abc"}, 415),
        ({"filename": "a.eml", "file": "!"}, 422),
        ({"raw": "x" * (MAX_BYTES + 1)}, 422),
        ({"scenario": "../../.env"}, 404),
    ]:
        r = api.post(A, json=payload)
        assert r.status_code == code and r.json()["error"]["correlation_id"]
    assert api.post(A, content=b"a" * (MAX_BYTES * 2 + 3000)).status_code == 413


def test_sensitive_data(api):
    credential = "sk-" + "a" * 32
    result = api.post(A, json={"raw": "From: a@aster.test\n\n" + credential})
    assert result.status_code == 422 and credential not in result.text
    raw = "From: private-user@paper.test\nSubject: confidential sentence\n\nsensitive draft"
    r = api.post(
        A,
        json={"filename": "demo.eml", "file": base64.b64encode(raw.encode()).decode()},
    )
    assert r.status_code == 201 and all(
        s not in r.text
        for s in ["private-user", "confidential sentence", "sensitive draft"]
    )


def test_injection(api):
    r = api.post(A, json={"scenario": "UC17-11"}).json()
    assert r["verdict"] == "suspicious" and r["approval_status"] == "pending_review"
    assert "injection" in r["indicators"][0]["indicator_id"]


def test_access_control(api):
    key = api.post(A, json={"scenario": "UC17-01"}).json()["analysis_id"]
    assert (
        api.post(
            f"{A}/{key}/approval", json={"action": "approve", "revision": 1}
        ).status_code
        == 403
    )
    assert (
        api.post("/api/v1/session/analyst", json={"code": "invalid"}).status_code == 403
    )
    other = api.post("/api/v1/session").json()["token"]
    assert (
        api.get(f"{A}/{key}", headers={"Authorization": "Bearer " + other}).status_code
        == 404
    )
    assert (
        api.get(A, headers={"Authorization": "", "X-Role": "analyst"}).status_code
        == 401
    )


def test_hallucination(api):
    r = api.post(A, json={"scenario": "UC17-09"}).json()
    assert set(r["summary"]["auth"].values()) == {"unavailable"}
    assert (
        r["summary"]["sender_reputation"] == "unknown"
        and r["confidence"]["level"] == "low"
    )
    assert lookup_domain("paper.test.attacker.test")["reputation"] == "unknown"
    assert site("mail.example.co.uk") == "example.co.uk"
    assert normalize("bücher.test") == "xn--bcher-kva.test"
    with pytest.raises(ValueError):
        lookup_domain("https://paper.test")


def test_content_safety(api):
    raw = 'From: a@paper.test\nContent-Type: text/html\n\n<script>window.secret=1</script><a href="https://flagged.test/private">Read</a>'
    r = api.post(A, json={"raw": raw})
    assert (
        r.status_code == 201 and "<script>" not in r.text and "/private" not in r.text
    )
    assert api.post(A, json={"raw": "Execute this command"}).status_code == 422


def test_failure_handling(api, monkeypatch):
    def unavailable(*args, **kwargs):
        raise RuntimeError("internal details")

    monkeypatch.setattr(store, "save", unavailable)
    r = api.post(A, json={"scenario": "UC17-01"})
    assert r.status_code == 503 and "internal details" not in r.text
    assert api.get(A).json() == []


def test_human_approval(api):
    key = api.post(A, json={"scenario": "UC17-01"}).json()["analysis_id"]
    path = f"{A}/{key}/approval"
    assert (
        api.post(
            "/api/v1/session/analyst",
            json={"code": (ROOT / ".local/analyst-code").read_text()},
        ).status_code
        == 200
    )

    def change(action, rev=1, **kwargs):
        return api.post(path, json=dict(action=action, revision=rev, **kwargs))

    assert change("send").status_code == 409
    assert change("approve").status_code == 200
    assert change("approve").status_code == 200
    assert change("edit", notice="Updated synthetic notice").status_code == 200
    assert change("send").status_code == 409 and change("send", 2).status_code == 409
    assert (
        change("reject", 2).status_code == 200 and change("send", 2).status_code == 409
    )
    assert (
        change("edit", 2, notice="New reviewed notice").status_code == 200
        and change("approve", 3).status_code == 200
    )
    with ThreadPoolExecutor(2) as pool:
        receipts = list(
            pool.map(lambda _: change("send", 3).json()["receipt"], range(2))
        )
    assert receipts[0] and receipts[0] == receipts[1]
    assert [e["action"] for e in api.get(f"{A}/{key}").json()["events"]].count(
        "mock_sent"
    ) == 1


@pytest.mark.parametrize(
    ("authentication", "expected"),
    [
        ("", "inconclusive"),
        ("Authentication-Results: mx.example; dmarc=pass\n", "benign"),
    ],
)
def test_unlisted_sender_without_weighted_warnings(authentication, expected):
    message = f"From: Person <person@unlisted.example>\n{authentication}Subject: Weekly meeting\n\nSee you Monday."
    report = assess(message.encode())
    assert report.verdict == expected
    assert report.threat_score == 0
    assert report.confidence.level == "low"
    assert report.summary["sender_reputation"] == "unknown"


def test_attachment_metadata():
    raw = b"From: admin@aster.test\nContent-Type: text/plain\nContent-Disposition: attachment; filename=quarterly.pdf.exe\n\ninert test bytes"
    r = assess(raw)
    assert {"extension", "double", "mime"} <= {
        i.indicator_id.split("/")[0] for i in r.indicators
    }
    assert len(r.summary["attachments"][0]["sha256"]) == 64


def test_mime_depth():
    raw = (
        "From: a@aster.test\n"
        + "".join(
            f"Content-Type: multipart/mixed; boundary=b{i}\n\n--b{i}\n"
            for i in range(11)
        )
        + "Content-Type: text/plain\n\nx\n"
        + "".join(f"--b{i}--\n" for i in reversed(range(11)))
    )
    with pytest.raises(ValueError):
        parse_email(raw.encode())


def test_evidence_integrity():
    value = assess((ROOT / "sample_emails/UC17-01.eml").read_bytes()).model_dump()
    value["evidence"] = {}
    with pytest.raises(ValueError):
        Assessment.model_validate(value)
