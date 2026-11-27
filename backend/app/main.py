import base64
import binascii
import json
import logging
import os
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from uuid import uuid4
from typing import Literal

from fastapi import FastAPI, Depends, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import Field, model_validator
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import google_inbox, mailbox, store
from .analysis import assess
from .config import MAX_BYTES, MODE, ROOT, data
from .models import Assessment, Strict

log = logging.getLogger("mailguard")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
PREFIX = "/api/v1"
HOSTED = os.getenv("VERCEL") == "1"
PUBLIC_HOSTS = {
    hostname
    for name in ("VERCEL_URL", "VERCEL_PROJECT_PRODUCTION_URL")
    if (hostname := os.getenv(name))
}
ALLOWED_ORIGINS = {
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    *(f"https://{host}" for host in PUBLIC_HOSTS),
}
SECRET = re.compile(
    r"\bsk-[A-Za-z0-9_-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:password|api_key|access_token)\s*[=:]\s*\S+",
    re.I,
)


class Submission(Strict):
    scenario: str | None = Field(default=None, max_length=40)
    raw: str | None = Field(default=None, max_length=MAX_BYTES)
    file: str | None = Field(default=None, max_length=MAX_BYTES * 2)
    filename: str | None = Field(default=None, max_length=256)

    @model_validator(mode="after")
    def one_source(self):
        if sum(x is not None for x in (self.scenario, self.raw, self.file)) != 1:
            raise ValueError("Choose one email source")
        return self


class Review(Strict):
    action: Literal["approve", "reject", "edit", "send"]
    revision: int = Field(ge=1)
    notice: str | None = Field(default=None, max_length=1000)


class Login(Strict):
    code: str = Field(min_length=1, max_length=128)


@asynccontextmanager
async def lifespan(app):
    store.initialize()
    if MODE not in ("offline", "foundry"):
        raise RuntimeError("MAILGUARD_MODE must be offline or foundry")
    yield


app = FastAPI(title="MailGuard AI", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["localhost", "127.0.0.1", "testserver", "[::1]", *sorted(PUBLIC_HOSTS)],
)


def error(status, message, correlation):
    return JSONResponse(
        {"error": {"message": message, "correlation_id": correlation}},
        status_code=status,
        headers={"X-Correlation-ID": correlation, "Cache-Control": "no-store"},
    )


@app.middleware("http")
async def limits(request: Request, call_next):
    cid = uuid4().hex
    request.state.cid = cid
    if HOSTED and request.url.path.startswith(f"{PREFIX}/inbox/"):
        return error(503, "Connected Gmail is available in the local workspace", cid)
    if request.method not in ("GET", "HEAD"):
        origin = request.headers.get("origin")
        if origin and origin not in ALLOWED_ORIGINS:
            return error(403, "Unrecognized workspace origin", cid)
        length = 0
        chunks = []
        async for chunk in request.stream():
            length += len(chunk)
            if length > MAX_BYTES * 2 + 2048:
                return error(413, "Request exceeds the local size limit", cid)
            chunks.append(chunk)
        request._body = b"".join(chunks)
    start = time.perf_counter()
    try:
        response = await call_next(request)
    except (sqlite3.Error, RuntimeError, OSError):
        return error(503, "Local storage or required service unavailable", cid)
    except Exception:
        return error(500, "Analysis service could not complete the request", cid)
    response.headers["X-Correlation-ID"] = cid
    response.headers["Cache-Control"] = "no-store"
    log.info(
        json.dumps(
            dict(
                correlation=cid,
                status=response.status_code,
                elapsed_ms=round((time.perf_counter() - start) * 1000),
            )
        )
    )
    return response


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return error(422, "Invalid fields or unsupported input", request.state.cid)


@app.exception_handler(store.Problem)
async def problem(request, exc):
    return error(exc.status, exc.message, request.state.cid)


def identity(req: Request):
    value = req.headers.get("authorization", "")
    return store.actor(
        value.removeprefix("Bearer ") if value.startswith("Bearer ") else ""
    )


@app.get(PREFIX + "/health")
def health():
    return {
        "status": "ready",
        "mode": MODE,
        "max_bytes": MAX_BYTES,
        "identity": "local simulated roles",
    }


@app.post(PREFIX + "/session")
def new_session():
    return {"token": store.session(), "role": "reporter"}


@app.get(PREFIX + "/session")
def session_info(user=Depends(identity)):
    return {"role": "analyst" if user["analyst"] else "reporter"}


@app.post(PREFIX + "/session/login")
def analyst_login(login: Login):
    return {"token": store.session(login.code), "role": "analyst"}


@app.post(PREFIX + "/session/logout")
def logout(user=Depends(identity)):
    store.sign_out(user)
    google_inbox.disconnect(user["digest"])
    return {"signed_out": True}


@app.post(PREFIX + "/session/analyst")
def analyst(login: Login, user=Depends(identity)):
    store.promote(user, login.code)
    return {"role": "analyst"}


@app.get(PREFIX + "/scenarios")
def scenarios():
    expected = data("evaluation/expected_results.json")
    return [
        case | {"expected": expected[case["id"]]}
        for case in data("evaluation/test_cases.json")
    ]


@app.post(PREFIX + "/analyses", response_model=Assessment, status_code=201)
async def create(item: Submission, user=Depends(identity)):
    expected = None
    if item.scenario is not None:
        labels = data("evaluation/expected_results.json")
        if item.scenario not in labels:
            raise store.Problem(404, "Unknown synthetic scenario")
        raw = (ROOT / "sample_emails" / (item.scenario + ".eml")).read_bytes()
        expected = labels[item.scenario]["verdict"]
    elif item.file is not None:
        if (
            not item.filename
            or not item.filename.lower().endswith(".eml")
            or re.search(r"[/\\\x00]", item.filename)
        ):
            raise store.Problem(415, "Choose a local .eml file")
        try:
            raw = base64.b64decode(item.file, validate=True)
        except binascii.Error:
            raise store.Problem(422, "Invalid encoded email")
    else:
        raw = (item.raw or "").encode()
    return await save_analysis(raw, user, scenario=item.scenario, expected=expected)


async def save_analysis(raw, user, *, scenario=None, expected=None, local_only=False):
    if len(raw) > MAX_BYTES:
        raise store.Problem(413, "Email exceeds the configured limit")
    if SECRET.search(raw.decode("utf-8", "ignore")):
        raise store.Problem(422, "Remove possible credentials before submitting")
    try:
        report = assess(raw, scenario is not None)
    except ValueError as exc:
        raise store.Problem(
            422, "Invalid email, unsupported encoding or parsing limit exceeded"
        ) from exc
    if MODE == "foundry" and not local_only:
        from .agent import interpret

        report = await interpret(report)
    store.save(report, user, scenario, expected)
    return report


@app.post(PREFIX + "/inbox/messages")
def inbox_messages(item: mailbox.InboxRequest, user=Depends(identity)):
    return mailbox.list_messages(item)


@app.post(PREFIX + "/inbox/analyses", response_model=Assessment, status_code=201)
async def inbox_analysis(item: mailbox.MailAnalysisRequest, user=Depends(identity)):
    raw = await run_in_threadpool(mailbox.read_message, item)
    return await save_analysis(raw, user, local_only=True)


@app.get(PREFIX + "/inbox/google/status")
def google_status(user=Depends(identity)):
    return google_inbox.status(user["digest"])


@app.post(PREFIX + "/inbox/google/start")
def google_start(item: google_inbox.Start, user=Depends(identity)):
    return google_inbox.start(user["digest"], item.origin)


@app.post(PREFIX + "/inbox/google/complete")
async def google_complete(item: google_inbox.Complete, user=Depends(identity)):
    return await google_inbox.complete(user["digest"], item)


@app.post(PREFIX + "/inbox/google/disconnect")
def google_disconnect(user=Depends(identity)):
    google_inbox.disconnect(user["digest"])
    return {"connected": False}


@app.post(PREFIX + "/inbox/google/messages")
async def google_messages(item: google_inbox.Page, user=Depends(identity)):
    return await google_inbox.messages(user["digest"], item.cursor)


@app.post(PREFIX + "/inbox/google/analyses", response_model=Assessment, status_code=201)
async def google_analysis(item: google_inbox.Message, user=Depends(identity)):
    raw = await google_inbox.read(user["digest"], item.id)
    return await save_analysis(raw, user, local_only=True)


@app.get(PREFIX + "/analyses")
def listing(user=Depends(identity)):
    return store.history(user)


@app.get(PREFIX + "/analyses/{key}")
@app.get(PREFIX + "/analyses/{key}/report")
def report(key: str, user=Depends(identity)):
    return store.detail(key, user)


@app.get(PREFIX + "/analyses/{key}/evidence")
def evidence(key: str, user=Depends(identity)):
    details = store.detail(key, user)["report"]
    return {
        "evidence": details.evidence,
        "knowledge_sources": details.knowledge_sources,
    }


@app.post(PREFIX + "/analyses/{key}/approval")
def review(key: str, item: Review, user=Depends(identity)):
    if item.notice and SECRET.search(item.notice):
        raise store.Problem(422, "Remove possible credentials from the notice")
    store.transition(key, user, item)
    return store.detail(key, user)
