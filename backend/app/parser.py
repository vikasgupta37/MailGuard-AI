import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

import tldextract

from .config import MAX_BYTES, data

_suffix = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)
URL = re.compile(r"https?://[^\s<>\"']+", re.I)


def normalize(value: str) -> str:
    try:
        ascii_name = value.strip().rstrip(".").encode("idna").decode().lower()
    except UnicodeError:
        return ""
    valid = re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
        ascii_name,
    )
    return ascii_name if valid else ""


def site(domain: str) -> str:
    domain = normalize(domain)
    parts = _suffix(domain)
    if domain.endswith((".test", ".example")):
        return ".".join(domain.split(".")[-2:])
    return parts.top_domain_under_public_suffix or domain


def lookup_domain(domain: str) -> dict:
    domain = normalize(domain)
    if not domain:
        raise ValueError("Invalid domain")
    for record in data("knowledge/domain_reputation.json"):
        if record["domain"] == domain:
            return record
    return dict(
        domain=domain,
        reputation="unknown",
        record_id="SYN-REP",
        reason="No exact local record",
    )


def host(url: str) -> str:
    try:
        return normalize(urlsplit(url).hostname or "")
    except ValueError:
        return ""


class TextLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.text = []
        self.links = []
        self.anchor = None

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.anchor = {"target": dict(attrs).get("href") or "", "display": ""}
            self.links.append(self.anchor)

    def handle_endtag(self, tag):
        if tag == "a":
            self.anchor = None

    def handle_data(self, value):
        self.text.append(value)
        if self.anchor is not None:
            self.anchor["display"] += value


def address_domain(header: str) -> str:
    return normalize(parseaddr(header)[1].rpartition("@")[2])


def parse_email(raw: bytes) -> dict:
    if not raw.strip() or len(raw) > MAX_BYTES:
        raise ValueError("Empty or oversized email")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        if not msg["From"] or not address_domain(str(msg["From"])) or msg.defects:
            raise ValueError(
                "A well-formed RFC email with a valid From header is required"
            )
        if any(
            len(msg.get_all(k, [])) > 1
            for k in ("From", "Reply-To", "Return-Path", "Subject")
        ):
            raise ValueError("Ambiguous duplicate header")
        body, links, attachments = [], [], []
        queue = [(msg, 0)]
        count = 0
        while queue:
            part, depth = queue.pop()
            count += 1
            if depth > 8 or count > 80 or part.defects:
                raise ValueError("Invalid or excessive MIME structure")
            filename = part.get_filename()
            mime = part.get_content_type()
            if part.is_multipart() and mime.startswith("multipart/"):
                queue.extend(
                    (child, depth + 1) for child in reversed(list(part.iter_parts()))
                )
                continue
            payload = part.get_payload(decode=True) or b""
            if (
                filename
                or part.get_content_disposition() == "attachment"
                or mime not in ("text/plain", "text/html")
            ):
                if len(payload) > MAX_BYTES // 2:
                    raise ValueError("Attachment size exceeds the configured limit")
                attachments.append(
                    dict(
                        name=(filename or "(unnamed)")[:256],
                        mime=mime,
                        size=len(payload),
                        sha256=hashlib.sha256(payload).hexdigest() if payload else None,
                    )
                )
                continue
            content = payload.decode(
                part.get_content_charset() or "utf-8", errors="replace"
            )
            if mime == "text/html":
                parser = TextLinks()
                parser.feed(content)
                body.append(" ".join(parser.text))
                links.extend(parser.links)
            else:
                body.append(content)
                links.extend(dict(display=u, target=u) for u in URL.findall(content))
        if len(links) > 100:
            raise ValueError("Too many links")
        headers = {
            k: str(msg.get(k, ""))[:1000]
            for k in (
                "From",
                "To",
                "Subject",
                "Date",
                "Message-ID",
                "Reply-To",
                "Return-Path",
            )
        }
        authentication = [
            str(v)[:1500] for v in msg.get_all("Authentication-Results", [])
        ]
        auth = {}
        for method in ("spf", "dkim", "dmarc"):
            values = {
                v.lower()
                for h in authentication
                for v in re.findall(
                    r"\b"
                    + method
                    + r"=(pass|fail|softfail|neutral|none|temperror|permerror)\b",
                    h,
                    re.I,
                )
            }
            auth[method] = (
                next(iter(values))
                if len(values) == 1
                else "conflicting"
                if values
                else "unavailable"
            )
        return dict(
            headers=headers,
            received=[str(v)[:400] for v in msg.get_all("Received", [])],
            authentication=authentication,
            auth=auth,
            body="\n".join(body),
            links=links,
            attachments=attachments,
        )
    except (RecursionError, LookupError, UnicodeError, TypeError, IndexError) as exc:
        raise ValueError("Malformed email or unsupported encoding") from exc
