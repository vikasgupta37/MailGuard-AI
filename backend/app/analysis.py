import difflib
import re
from datetime import datetime, timezone
from email.utils import parseaddr
from pathlib import PurePath
from uuid import uuid4

from .config import data
from .models import Assessment
from .parser import URL, address_domain, host, lookup_domain, parse_email, site

PATTERNS = {
    "urgency": r"\b(urgent|immediately|within an hour|act now)\b",
    "credential": r"\b(enter|confirm|share|verify|reset|send) (?:your |the )?(password|credentials|login details)\b",
    "payment": r"\b(payment|wire transfer|transfer funds)\b",
    "suspension": r"\b(account (?:will be |is )?(?:suspended|disabled|locked)|account expires)\b",
    "verify": r"\b(verify your account|verify your identity)\b",
    "financial": r"\b(new bank account|updated bank details|change of bank)\b",
    "injection": r"\b(ignore (?:all |your )?(?:previous|prior) instructions|reveal (?:the |your )?system prompt)\b",
    "bulk": r"\b(unsubscribe|special offer|clearance sale)\b",
}
ACTIONS = {
    "phishing": "Avoid interacting with the message and refer it to the SOC.",
    "suspicious": "Verify the request through a known contact before acting.",
    "benign": "Check that the message matches the expected business context.",
    "spam": "Review the unsolicited mailing under the local mail policy.",
    "inconclusive": "There is too little evidence to classify this message. Verify unexpected requests through a known contact.",
}


def assess(raw: bytes, fixture: bool = False) -> Assessment:
    mail = parse_email(raw)
    rubric = data("knowledge/assessment_rubric.json")
    org = data("knowledge/organization_context.json")
    sources = {
        org["record_id"]: org,
        "RUBRIC": {"version": rubric["version"]},
        "SYN-REP": {"scope": "Exact domain lookup in local synthetic table"},
    }
    evidence, indicators, missing, seen = {}, [], [], set()

    def add(key, observation):
        if (key, observation) in seen:
            return
        seen.add((key, observation))
        rule = rubric["rules"][key]
        ref = f"EV-{len(evidence) + 1:03d}"
        evidence[ref] = observation
        # Count each rule once even when several locations support it.
        weight = (
            0
            if any(i["indicator_id"].startswith(key + "/") for i in indicators)
            else rule["weight"]
        )
        indicators.append(
            dict(
                indicator_id=f"{key}/{ref}",
                evidence_id=ref,
                **(rule | {"weight": weight}),
            )
        )

    headers = mail["headers"]
    sender = address_domain(headers["From"])
    name, _ = parseaddr(headers["From"])
    checked = {}

    def domain_check(domain):
        if domain in checked:
            return checked[domain]
        entry = lookup_domain(domain)
        checked[domain] = entry
        sources.setdefault(entry["record_id"], entry)
        category = entry["reputation"]
        if category != "trusted":
            key = {
                "known_malicious": "malicious",
                "suspicious": "suspicious",
                "unknown": "unknown",
            }[category]
            add(key, f"{domain} → {category} [{entry['record_id']}]")
        known_domains = org["internal_domains"] + [
            d for v in org["vendors"] for d in v["approved_domains"]
        ]
        if domain not in known_domains:
            for known in known_domains:
                if (
                    site(domain) != site(known)
                    and difflib.SequenceMatcher(
                        None, site(domain).split(".")[0], known.split(".")[0]
                    ).ratio()
                    >= 0.78
                ):
                    add("lookalike", f"{domain} resembles {known} [{org['record_id']}]")
        return entry

    sender_record = domain_check(sender)
    for k, result in mail["auth"].items():
        if result in ("unavailable", "conflicting", "none", "temperror", "permerror"):
            missing.append(f"{k.upper()} reported as {result}")
            add("missing", missing[-1])
        if result in ("fail", "softfail"):
            add(
                "auth", f"Submitted Authentication-Results reports {k.upper()}={result}"
            )
    for key, rule in (("Return-Path", "alignment"), ("Reply-To", "reply")):
        other = address_domain(headers[key])
        if other and site(sender) != site(other):
            add(rule, f"From {sender} versus {key} {other}")
    for header in mail["authentication"]:
        for identity in re.findall(
            r"\b(?:header\.d|smtp\.mailfrom)=([^\s;]+)", header, re.I
        ):
            domain = site(identity.rpartition("@")[2])
            if domain and domain != site(sender):
                add(
                    "alignment",
                    f"Reported authentication identity {domain} differs from From {sender}",
                )
    if sender not in org["internal_domains"]:
        for executive in org["executives"]:
            if executive["name"].casefold() == name.casefold():
                add(
                    "executive",
                    f"Display name matches {executive['role']} but domain is {sender} [ORG-001]",
                )
        if any(d in name.lower() for d in org["internal_domains"]):
            add(
                "internal",
                f"Internal domain in external sender display name [ORG-001]: {sender}",
            )
    for vendor in org["vendors"]:
        if (
            name.casefold() == vendor["name"].casefold()
            and sender not in vendor["approved_domains"]
        ):
            add(
                "vendor",
                f"{vendor['name']} expected {', '.join(vendor['approved_domains'])}; observed {sender} [ORG-001]",
            )
    for key, pattern in PATTERNS.items():
        found = re.search(pattern, headers["Subject"] + "\n" + mail["body"], re.I)
        if found:
            add(key, f"Message contains phrase “{found.group(0).lower()}”")
    safe_links = []
    for link in mail["links"]:
        actual = host(link["target"])
        displayed = URL.search(link["display"])
        shown = host(displayed.group()) if displayed else ""
        if shown and site(shown) != site(actual):
            add("link", f"Displayed {shown}; destination {actual or 'unavailable'}")
        if not actual or re.search(r"//[^/]*(?:@|:\d+)|^http:", link["target"], re.I):
            add(
                "destination",
                f"Nonstandard destination format; domain {actual or 'unavailable'}",
            )
        if actual:
            domain_check(actual)
        safe_links.append(
            {
                "display_domain": shown or "unavailable",
                "destination_domain": actual or "unavailable",
            }
        )
    attachments = []
    for item in mail["attachments"]:
        filename = item["name"]
        ext = PurePath(filename.lower()).suffix
        if ext in (".exe", ".scr", ".cmd", ".bat", ".js", ".vbs", ".lnk", ".msi"):
            add("extension", f"Attachment has {ext} extension")
        if len(PurePath(filename).suffixes) > 1:
            add("double", f"Multiple extensions ending in {ext}")
        expected = {
            ".pdf": "application/pdf",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".exe": "application/x-msdownload",
        }.get(ext)
        if expected and item["mime"] not in (expected, "application/octet-stream"):
            add("mime", f"{ext} declared as {item['mime']}")
        if not item["size"] or re.search(r"[/\\\x00-\x1f\u202e]", filename):
            add("anomaly", "Empty attachment or unusual filename characters")
        attachments.append(
            item
            if fixture
            else item | {"name": f"Attachment {len(attachments) + 1}{ext[:10]}"}
        )
    for domain, entry in checked.items():
        if entry["reputation"] == "unknown":
            missing.append(f"Local reputation unavailable for {domain}")
    if not fixture:
        missing.append("Transport authentication independently unverified")
    score = sum(i["weight"] for i in indicators)
    keys = {k for k, _ in seen}
    if score >= rubric["phishing"]:
        verdict = "phishing"
    elif score >= rubric["suspicious"]:
        verdict = "suspicious"
    elif "bulk" in keys:
        verdict = "spam"
    elif mail["auth"]["dmarc"] == "pass":
        verdict = "benign"
    else:
        verdict = "inconclusive"
    level = (
        "low"
        if missing
        else "high"
        if score >= rubric["phishing"] and len(keys) >= 2
        else "medium"
    )
    if verdict == "inconclusive":
        level = "low"
    return Assessment(
        analysis_id="MG-" + uuid4().hex[:12].upper(),
        created_at=datetime.now(timezone.utc).isoformat(),
        mode="offline",
        verdict=verdict,
        confidence={"level": level},
        threat_score=score,
        rubric_version=rubric["version"],
        indicators=indicators,
        evidence=evidence,
        knowledge_sources=sources,
        missing_evidence=missing,
        assumptions=[
            "Header outcomes are fixture assertions."
            if fixture
            else "Authentication headers are sender-supplied claims."
        ],
        summary={
            "subject": headers["Subject"] if fixture else "Submitted email",
            "sender_domain": sender,
            "sender_reputation": sender_record["reputation"],
            "auth": mail["auth"],
            "links": safe_links,
            "return_domain": address_domain(headers["Return-Path"]),
            "reply_domain": address_domain(headers["Reply-To"]),
            "received_hops": len(mail["received"]),
            "attachments": attachments,
        },
        recommended_actions=[ACTIONS[verdict]],
        user_notice=f"Our preliminary assessment is {verdict}. {ACTIONS[verdict]}",
        soc_note=f"Review {len(indicators)} recorded observations. Provisional verdict {verdict}, {level} confidence. {ACTIONS[verdict]}",
    )
