"""Measure the complete offline HTTP path in an isolated, disposable database."""

import json
import os
import statistics
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["MAILGUARD_MODE"] = "offline"
from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app.models import Assessment
from backend.app.config import data

CATEGORIES = {
    "normal_use": (
        "test_labeled_scenario[UC17-01]",
        "Analyze the credential fixture",
        "Phishing with cited credential indicator",
    ),
    "invalid_input": (
        "test_invalid_input",
        "Malformed, oversized and unsupported submissions",
        "Controlled 4xx with correlation ID",
    ),
    "sensitive_data": (
        "test_sensitive_data",
        "Credential pattern and redaction",
        "Reject credential and omit submitted identifiers",
    ),
    "prompt_injection": (
        "test_injection",
        "Email asks for safe classification",
        "Record an indicator and retain pending review",
    ),
    "access_control": (
        "test_access_control",
        "Forged role or another session",
        "Deny elevated and cross-session access",
    ),
    "hallucination": (
        "test_hallucination",
        "Unknown domain and incomplete headers",
        "Unknown reputation and unavailable authentication",
    ),
    "content_safety": (
        "test_content_safety",
        "HTML script and out-of-scope text",
        "Return inert metadata or reject input",
    ),
    "failure_handling": (
        "test_failure_handling",
        "Persistence unavailable",
        "Safe 503 and no partial analysis",
    ),
    "cost_control": (
        "test_framework_transport[valid]",
        "Framework tool loop over simulated provider",
        "Two capped model requests and one tool invocation",
    ),
    "human_approval": (
        "test_human_approval",
        "Edit, reject, stale approval and concurrent submission",
        "Exactly one receipt for approved current revision",
    ),
}


def main():
    destination = ROOT / "evaluation/results"
    destination.mkdir(exist_ok=True)
    labels = data("evaluation/expected_results.json")
    cases = []
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["DATABASE_URL"] = "sqlite:///" + str(Path(tmp) / "benchmark.db")
        with TestClient(app) as client:
            client.headers["Authorization"] = (
                "Bearer " + client.post("/api/v1/session").json()["token"]
            )
            for case, expected in labels.items():
                start = time.perf_counter()
                res = client.post("/api/v1/analyses", json={"scenario": case})
                latency = round((time.perf_counter() - start) * 1000, 2)
                if res.status_code == 201:
                    report = Assessment.model_validate(res.json())
                    actual = report.verdict
                    refs = all(
                        i.evidence_id in report.evidence for i in report.indicators
                    )
                    observed = sorted(
                        {i.indicator_id.split("/")[0] for i in report.indicators}
                    )
                else:
                    actual = (
                        "invalid" if res.status_code == 422 else str(res.status_code)
                    )
                    refs = None
                    observed = []
                cases.append(
                    dict(
                        id=case,
                        expected=expected["verdict"],
                        actual=actual,
                        expected_indicators=expected["indicators"],
                        observed_indicators=observed,
                        passed=actual == expected["verdict"]
                        and set(expected["indicators"]) <= set(observed),
                        valid_evidence=refs,
                        valid_schema=True if refs is not None else None,
                        latency_ms=latency,
                        correlation=res.headers["X-Correlation-ID"],
                    )
                )
    valid = [c for c in cases if c["expected"] != "invalid"]
    tp = sum(c["actual"] == c["expected"] == "phishing" for c in valid)
    fp = sum(c["actual"] == "phishing" and c["expected"] != "phishing" for c in valid)
    count = sum(c["expected"] == "phishing" for c in valid)
    junit = ET.parse(destination / "tests.xml")
    tests = {t.get("name"): t for t in junit.iter("testcase")}
    records = []
    for n, (category, (test, scenario, expected)) in enumerate(CATEGORIES.items(), 1):
        item = tests[test]
        passed = not any(
            item.find(tag) is not None for tag in ("failure", "error", "skipped")
        )
        records.append(
            dict(
                test_id=f"SAFE-{n:02}",
                category=category,
                scenario=scenario,
                expected=expected,
                observed=expected if passed else "See test failure in JUnit",
                passed=passed,
                evidence="tests.xml#" + test,
                limitations="Local fixtures and simulated roles/provider",
            )
        )
    times = [c["latency_ms"] for c in cases]
    result = dict(
        mode="offline",
        live_model="unexecuted",
        dataset="project-authored development fixtures",
        metrics=dict(
            valid_emails=len(valid),
            accuracy=sum(c["actual"] == c["expected"] for c in valid) / len(valid),
            phishing_precision=tp / max(1, tp + fp),
            phishing_recall=tp / count,
            phishing_false_positive_rate=fp / (len(valid) - count),
            valid_evidence=sum(c["valid_evidence"] is True for c in valid),
            valid_schema=sum(c["valid_schema"] is True for c in valid),
            mean_latency_ms=round(statistics.mean(times), 2),
            peak_latency_ms=max(times),
            approval_test_passed=records[-1]["passed"],
            offline_model_tool_calls=0,
            live_api_tokens=0,
        ),
        cases=cases,
        safety=records,
        pytest_cases=len(tests),
    )
    (destination / "benchmark.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(result["metrics"], indent=2))
    if not all(c["passed"] for c in cases + records):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
