"""Google authorization and Gmail API access for the local connected inbox."""

import asyncio
import base64
import binascii
import hashlib
import os
import secrets
from threading import Lock
from time import monotonic
from typing import Literal
from urllib.parse import urlencode

import httpx
from pydantic import Field

from .config import MAX_BYTES
from .models import Strict
from .store import Problem

SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me"
_pending: dict[str, tuple[str, str, str, float]] = {}
_connections: dict[str, tuple[str, float]] = {}
_lock = Lock()


class Start(Strict):
    origin: Literal["http://127.0.0.1:5173", "http://localhost:5173"]


class Complete(Strict):
    state: str = Field(min_length=1, max_length=128)
    code: str | None = Field(default=None, min_length=1, max_length=4096)


class Page(Strict):
    cursor: str | None = Field(default=None, min_length=1, max_length=1024)


class Message(Strict):
    id: str = Field(max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


def _prune():
    now = monotonic()
    for collection in (_pending, _connections):
        for owner, entry in list(collection.items()):
            if entry[-1] <= now:
                del collection[owner]


def status(owner: str):
    with _lock:
        _prune()
        return {"connected": owner in _connections}


def disconnect(owner: str):
    with _lock:
        _pending.pop(owner, None)
        _connections.pop(owner, None)


def _configuration() -> tuple[str, str]:
    client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    client_secret = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        raise Problem(
            503,
            "Google sign-in needs a Google OAuth client ID and secret. See the MailGuard README for setup.",
        )
    return client_id, client_secret


def start(owner: str, origin: str):
    client_id, _ = _configuration()
    redirect = origin + "/"
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    with _lock:
        _prune()
        _pending[owner] = (state, verifier, redirect, monotonic() + 600)
    query = urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect,
            "response_type": "code",
            "scope": SCOPE,
            "state": state,
            "access_type": "online",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
    )
    return {"url": f"https://accounts.google.com/o/oauth2/v2/auth?{query}"}


async def complete(owner: str, item: Complete):
    with _lock:
        _prune()
        pending = _pending.get(owner)
        if pending is None or not secrets.compare_digest(
            item.state.encode(), pending[0].encode()
        ):
            raise Problem(
                400, "Google sign-in has expired. Start again from Connected inbox."
            )
        del _pending[owner]
    if item.code is None:
        raise Problem(400, "Google authorization was cancelled.")
    _, verifier, redirect, _ = pending
    client_id, secret = _configuration()
    try:
        async with httpx.AsyncClient(timeout=12) as client:
            result = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "code": item.code,
                    "client_id": client_id,
                    "client_secret": secret,
                    "redirect_uri": redirect,
                    "grant_type": "authorization_code",
                    "code_verifier": verifier,
                },
            )
        result.raise_for_status()
        token = result.json()
        if SCOPE not in token.get("scope", "").split():
            raise Problem(403, "Allow read-only Gmail access to connect your inbox.")
        access_token = token["access_token"]
        expires = int(token["expires_in"])
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        raise Problem(
            502, "Google could not complete sign-in. Try connecting again."
        ) from None
    with _lock:
        _connections[owner] = (access_token, monotonic() + min(expires, 3600))
    return {"connected": True}


def _auth(owner: str) -> dict:
    with _lock:
        _prune()
        connection = _connections.get(owner)
    if connection is None:
        raise Problem(401, "Google access expired. Connect your inbox again.")
    return {"Authorization": f"Bearer {connection[0]}"}


async def _get(client, path, params=None):
    try:
        result = await client.get(f"{GMAIL}/{path}", params=params)
        if result.status_code == 401:
            raise Problem(401, "Google access expired. Connect your inbox again.")
        if result.status_code == 403:
            raise _forbidden(result)
        if result.status_code == 429:
            raise Problem(429, "Gmail is limiting requests. Wait a minute and refresh.")
        if result.status_code == 404:
            raise Problem(404, "This email is no longer available.")
        result.raise_for_status()
        return result.json()
    except (httpx.HTTPError, ValueError):
        raise Problem(502, "Gmail could not load your messages. Try again.") from None


def _forbidden(result: httpx.Response) -> Problem:
    try:
        error = result.json()["error"]
        reasons = {
            item["reason"]
            for field in ("errors", "details")
            for item in error.get(field, [])
            if isinstance(item, dict) and isinstance(item.get("reason"), str)
        }
    except (ValueError, KeyError, AttributeError, TypeError):
        reasons = set()

    if reasons & {"SERVICE_DISABLED", "accessNotConfigured"}:
        return Problem(
            403,
            "The Gmail API is disabled. Enable it in the Google Cloud project that owns MailGuard’s OAuth client, then refresh.",
        )
    if reasons & {"ACCESS_TOKEN_SCOPE_INSUFFICIENT", "insufficientPermissions"}:
        return Problem(
            403,
            "Google did not grant Gmail read access. Disconnect, reconnect, and allow read-only Gmail access.",
        )
    if "domainPolicy" in reasons:
        return Problem(
            403,
            "Your Google Workspace administrator has restricted Gmail access for this app.",
        )
    if reasons & {
        "dailyLimitExceeded",
        "rateLimitExceeded",
        "userRateLimitExceeded",
        "quotaExceeded",
    }:
        return Problem(
            429,
            "The Gmail API quota was reached. Check the project’s Gmail API quotas or try again later.",
        )
    return Problem(
        403,
        "Google denied access to the Gmail API. Check that it is enabled in the OAuth client’s Google Cloud project.",
    )


async def messages(owner: str, cursor: str | None):
    async with httpx.AsyncClient(headers=_auth(owner), timeout=12) as client:
        params = {"labelIds": "INBOX", "maxResults": 20}
        if cursor:
            params["pageToken"] = cursor
        page = await _get(client, "messages", params)

        async def metadata(message):
            key = Message(id=message["id"]).id
            try:
                item = await _get(
                    client,
                    f"messages/{key}",
                    [
                        ("format", "metadata"),
                        ("metadataHeaders", "Subject"),
                        ("metadataHeaders", "From"),
                        ("metadataHeaders", "Date"),
                        ("fields", "payload(headers),sizeEstimate"),
                    ],
                )
            except Problem as exc:
                if exc.status == 404:
                    return None
                raise
            headers = {
                h["name"].lower(): h["value"]
                for h in item.get("payload", {}).get("headers", [])
            }
            return {
                "uid": key,
                "subject": headers.get("subject", "(No subject)")[:320],
                "sender": headers.get("from", "Unknown sender")[:320],
                "date": headers.get("date", "")[:160],
                "size": item.get("sizeEstimate", 0),
            }

        batch = await asyncio.gather(
            *(metadata(item) for item in page.get("messages", []))
        )
        return {
            "messages": [item for item in batch if item is not None],
            "next_before": page.get("nextPageToken"),
        }


async def read(owner: str, key: str) -> bytes:
    async with httpx.AsyncClient(headers=_auth(owner), timeout=12) as client:
        item = await _get(
            client,
            f"messages/{key}",
            {"format": "metadata", "fields": "sizeEstimate,labelIds"},
        )
        if "INBOX" not in item.get("labelIds", []):
            raise Problem(404, "This email is no longer in the inbox.")
        if item.get("sizeEstimate", 0) > MAX_BYTES:
            raise Problem(413, "This email exceeds the configured analysis size limit.")
        item = await _get(client, f"messages/{key}", {"format": "raw", "fields": "raw"})
    try:
        raw = item["raw"]
        if len(raw) > ((MAX_BYTES + 2) // 3) * 4:
            raise Problem(413, "This email exceeds the configured analysis size limit.")
        return base64.b64decode(
            raw + "=" * (-len(raw) % 4), altchars=b"-_", validate=True
        )
    except (KeyError, ValueError, TypeError, binascii.Error):
        raise Problem(502, "Gmail returned an incomplete email.") from None
