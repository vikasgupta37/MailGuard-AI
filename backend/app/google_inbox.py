"""Google authorization and Gmail API access for the connected inbox."""

import asyncio
import base64
import binascii
import hashlib
import os
import secrets
from time import time
from urllib.parse import urlencode

import httpx
from cryptography.fernet import Fernet, InvalidToken
from pydantic import Field
from starlette.concurrency import run_in_threadpool

from . import store
from .config import MAX_BYTES
from .models import Strict
from .store import Problem

SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me"
LOCAL_ORIGINS = {"http://127.0.0.1:5173", "http://localhost:5173"}
_LOCAL_KEY = Fernet.generate_key()


class Start(Strict):
    origin: str = Field(min_length=1, max_length=256)


class Complete(Strict):
    state: str = Field(min_length=1, max_length=128)
    code: str | None = Field(default=None, min_length=1, max_length=4096)


class Page(Strict):
    cursor: str | None = Field(default=None, min_length=1, max_length=1024)


class Message(Strict):
    id: str = Field(max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


def _encryption():
    key = os.getenv("MAILGUARD_GOOGLE_TOKEN_KEY")
    if not key and os.getenv("VERCEL") != "1":
        return Fernet(_LOCAL_KEY)
    try:
        return Fernet((key or "").encode())
    except (ValueError, binascii.Error):
        raise Problem(503, "Google sign-in storage is not configured.") from None


def _access_token(owner: str) -> str | None:
    with store.database() as con:
        row = con.execute(
            """SELECT encrypted FROM google_connections
               WHERE session_digest=? AND phase='connected' AND expires>?""",
            (owner, int(time())),
        ).fetchone()
    if row:
        try:
            return _encryption().decrypt(row["encrypted"].encode()).decode()
        except InvalidToken:
            return None
    return None


def status(owner: str):
    return {"connected": _access_token(owner) is not None}


def disconnect(owner: str):
    with store.database(True) as con:
        con.execute("DELETE FROM google_connections WHERE session_digest=?", (owner,))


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
    if os.getenv("VERCEL") == "1":
        domain = os.getenv("VERCEL_PROJECT_PRODUCTION_URL")
        if not domain or origin != f"https://{domain}":
            raise Problem(403, "Open MailGuard’s production URL to connect Gmail.")
    elif origin not in LOCAL_ORIGINS:
        raise Problem(403, "Unrecognized workspace origin")
    client_id, _ = _configuration()
    redirect = origin + "/"
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    encrypted = _encryption().encrypt(f"{verifier}\n{redirect}".encode()).decode()
    now = int(time())
    with store.database(True) as con:
        con.execute("DELETE FROM google_connections WHERE expires<=?", (now,))
        con.execute(
            """INSERT INTO google_connections(session_digest,flow,phase,expires,encrypted)
               SELECT digest,?,'pending',?,? FROM sessions WHERE digest=?
               ON CONFLICT(session_digest) DO UPDATE SET
               flow=excluded.flow, phase=excluded.phase,
               expires=excluded.expires, encrypted=excluded.encrypted""",
            (store.digest(state), now + 600, encrypted, owner),
        )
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


def _claim(owner: str, flow: str) -> tuple[str, str]:
    with store.database(True) as con:
        pending = con.execute(
            """UPDATE google_connections SET phase='exchanging'
               WHERE session_digest=? AND flow=? AND phase='pending' AND expires>?
               RETURNING encrypted""",
            (owner, flow, int(time())),
        ).fetchone()
    if pending:
        try:
            verifier, redirect = (
                _encryption().decrypt(pending["encrypted"].encode()).decode().split("\n", 1)
            )
            return verifier, redirect
        except InvalidToken:
            pass
    raise Problem(400, "Google sign-in has expired. Start again from Connected inbox.")


def _save_access(owner: str, flow: str, access_token: str, expires: int):
    encrypted = _encryption().encrypt(access_token.encode()).decode()
    with store.database(True) as con:
        result = con.execute(
            """UPDATE google_connections SET phase='connected', expires=?, encrypted=?
               WHERE session_digest=? AND flow=? AND phase='exchanging' AND expires>?""",
            (int(time()) + min(expires, 3600), encrypted, owner, flow, int(time())),
        )
        if not result.rowcount:
            raise Problem(400, "Google sign-in has expired. Start again from Connected inbox.")


async def complete(owner: str, item: Complete):
    flow = store.digest(item.state)
    verifier, redirect = await run_in_threadpool(_claim, owner, flow)
    if item.code is None:
        raise Problem(400, "Google authorization was cancelled.")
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
        if not isinstance(access_token, str) or not access_token or expires <= 0:
            raise ValueError("Invalid access token response")
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        raise Problem(
            502, "Google could not complete sign-in. Try connecting again."
        ) from None
    await run_in_threadpool(_save_access, owner, flow, access_token, expires)
    return {"connected": True}


def _auth(owner: str) -> dict:
    access_token = _access_token(owner)
    if access_token is None:
        raise Problem(401, "Google access expired. Connect your inbox again.")
    return {"Authorization": f"Bearer {access_token}"}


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
    headers = await run_in_threadpool(_auth, owner)
    async with httpx.AsyncClient(headers=headers, timeout=12) as client:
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
    headers = await run_in_threadpool(_auth, owner)
    async with httpx.AsyncClient(headers=headers, timeout=12) as client:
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
