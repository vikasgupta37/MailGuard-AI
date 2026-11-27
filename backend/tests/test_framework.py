import asyncio
import json

import httpx
import pytest
from openai import AsyncOpenAI

from backend.app.agent import interpret, MAX_TOKENS
from backend.app.analysis import assess
from backend.app.config import ROOT
from backend.app.store import Problem
from main import build_host


def test_responses_host():
    assert build_host() is not None


@pytest.mark.parametrize(
    "behavior", ["valid", "invented", "rate_limit", "auth", "timeout"]
)
def test_framework_transport(behavior):
    report = assess((ROOT / "sample_emails/UC17-01.eml").read_bytes(), True)
    requests = []

    def transport(req):
        body = json.loads(req.content)
        requests.append(body)
        assert len(requests) <= 6
        assert body["max_output_tokens"] == MAX_TOKENS
        assert "send_notice" not in str(
            body
        ) and "enter your password immediately" not in str(body)
        if behavior == "timeout":
            raise httpx.ReadTimeout("fixture timeout", request=req)
        if behavior in ("rate_limit", "auth"):
            return httpx.Response(
                429 if behavior == "rate_limit" else 401,
                json={"error": {"message": "fixture rejection"}},
            )
        called = any(m.get("type") == "function_call_output" for m in body["input"])
        if not called:
            output = {
                "id": "fc_1",
                "call_id": "call_1",
                "type": "function_call",
                "name": "case_evidence",
                "arguments": "{}",
                "status": "completed",
            }
        else:
            value = json.dumps(
                {
                    "verdict": "phishing",
                    "evidence_ids": ["EV-001" if behavior == "valid" else "absent"],
                    "user_focus": "general",
                }
            )
            output = {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": value, "annotations": []}],
            }
        return httpx.Response(
            200,
            json={
                "id": "resp_fixture",
                "model": "fixture",
                "object": "response",
                "created_at": 1,
                "status": "completed",
                "output": [output],
            },
        )

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as h:
            async with AsyncOpenAI(
                api_key="offline-fixture", http_client=h, max_retries=0
            ) as client:
                return await interpret(report, client=client)

    if behavior == "valid":
        result = asyncio.run(run())
        assert (
            result.mode == "foundry"
            and result.tool_calls == 1
            and "EV-001" in result.soc_note
        )
        assert len(requests) == 2
    else:
        with pytest.raises(Problem) as exc:
            asyncio.run(run())
        assert (
            exc.value.status
            == {"rate_limit": 429, "auth": 502, "invented": 502, "timeout": 504}[
                behavior
            ]
        )
        assert len(requests) <= 4


def test_no_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(Problem) as exc:
        asyncio.run(
            interpret(assess((ROOT / "sample_emails/UC17-06.eml").read_bytes(), True))
        )
    assert exc.value.status == 503


def test_live_run_budget(monkeypatch):
    from collections import deque
    from backend.app import agent

    monkeypatch.setattr(agent, "_recent_runs", deque())
    for _ in range(6):
        agent.reserve_live_run()
    with pytest.raises(Problem) as exc:
        agent.reserve_live_run()
    assert exc.value.status == 429
