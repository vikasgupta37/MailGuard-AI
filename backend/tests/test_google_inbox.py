import base64
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from backend.app import google_inbox


@pytest.mark.parametrize(
    ("details", "status", "message"),
    [
        ({"details": [{"reason": "SERVICE_DISABLED"}]}, 403, "Gmail API is disabled"),
        (
            {"details": [{"reason": "ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]},
            403,
            "read access",
        ),
        ({"errors": [{"reason": "domainPolicy"}]}, 403, "administrator"),
        ({"errors": [{"reason": "userRateLimitExceeded"}]}, 429, "quota"),
        ({}, 403, "Google denied access"),
    ],
)
def test_google_permission_error(details, status, message):
    result = httpx.Response(
        403, json={"error": details | {"message": "private provider details"}}
    )
    error = google_inbox._forbidden(result)
    assert error.status == status
    assert message in error.message
    assert "private provider details" not in error.message


@pytest.mark.parametrize("hosted", [False, True])
def test_google_workspace_authorization(api, monkeypatch, hosted):
    origin = {"origin": "http://127.0.0.1:5173"}
    if hosted:
        hostname = "mailguard.example"
        monkeypatch.setenv("VERCEL", "1")
        monkeypatch.setenv("VERCEL_PROJECT_PRODUCTION_URL", hostname)
        monkeypatch.setenv(
            "MAILGUARD_GOOGLE_TOKEN_KEY", google_inbox.Fernet.generate_key().decode()
        )
        origin = {"origin": f"https://{hostname}"}
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)
    prefix = "/api/v1/inbox/google"
    assert api.post(f"{prefix}/start", json=origin).status_code == 503
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "mock-client")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "mock-secret")
    assert api.post(
        f"{prefix}/start", json={"origin": "https://unrecognized.example"}
    ).status_code == 403
    url = api.post(f"{prefix}/start", json=origin).json()["url"]
    params = parse_qs(urlparse(url).query)
    assert params["scope"] == [google_inbox.SCOPE]
    assert params["redirect_uri"] == [origin["origin"] + "/"]
    assert "client_secret" not in params
    callback = {"state": params["state"][0], "code": "mock-code"}
    another = api.post("/api/v1/session").json()["token"]
    assert (
        api.post(
            f"{prefix}/complete",
            json=callback,
            headers={"Authorization": f"Bearer {another}"},
        ).status_code
        == 400
    )

    raw = b"From: Person <person@example.com>\r\nSubject: Test\r\n\r\nHello"

    def google_response(request):
        if request.url.host == "oauth2.googleapis.com":
            token_request = parse_qs(request.content.decode())
            assert token_request["code_verifier"] and token_request["code"] == [
                "mock-code"
            ]
            return httpx.Response(
                200,
                json={
                    "access_token": "mock-access",
                    "expires_in": 3600,
                    "scope": google_inbox.SCOPE,
                },
            )
        assert request.headers["authorization"] == "Bearer mock-access"
        if request.url.path.endswith("/messages"):
            assert request.url.params["labelIds"] == "INBOX"
            return httpx.Response(200, json={"messages": [{"id": "abcd"}]})
        match request.url.params["format"]:
            case "metadata":
                if request.url.params["fields"] == "sizeEstimate,labelIds":
                    return httpx.Response(
                        200, json={"labelIds": ["INBOX"], "sizeEstimate": len(raw)}
                    )
                return httpx.Response(
                    200,
                    json={
                        "payload": {"headers": [{"name": "Subject", "value": "Test"}]}
                    },
                )
            case "raw":
                return httpx.Response(
                    200,
                    json={"raw": base64.urlsafe_b64encode(raw).decode().rstrip("=")},
                )
        raise AssertionError("Unexpected Gmail request")

    client = httpx.AsyncClient
    monkeypatch.setattr(
        google_inbox.httpx,
        "AsyncClient",
        lambda **kwargs: client(
            transport=httpx.MockTransport(google_response), **kwargs
        ),
    )
    assert api.post(f"{prefix}/complete", json=callback).json() == {"connected": True}
    assert api.post(f"{prefix}/complete", json=callback).status_code == 400
    assert api.get(f"{prefix}/status").json() == {"connected": True}
    page = api.post(f"{prefix}/messages", json={}).json()
    assert page["messages"][0]["subject"] == "Test"
    report = api.post(f"{prefix}/analyses", json={"id": "abcd"})
    assert report.status_code == 201 and report.json()["mode"] == "offline"
    assert api.post(f"{prefix}/disconnect", json={}).json() == {"connected": False}
    assert api.post(f"{prefix}/messages", json={}).status_code == 401
    api.post("/api/v1/session/logout")
    assert api.get(f"{prefix}/status").status_code == 401
