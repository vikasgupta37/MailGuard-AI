import imaplib

from backend.app import mailbox
from backend.app.config import MAX_BYTES


class GmailStub:
    raw = b"From: Example <person@example.com>\r\nSubject: Example\r\n\r\nHello"
    commands = []
    reject_login = False

    def __init__(self, host, port, *, ssl_context, timeout):
        assert (host, port) == ("imap.gmail.com", 993)
        assert ssl_context.check_hostname

    def login(self, email, password):
        if self.reject_login:
            raise imaplib.IMAP4.error("Private provider error")
        assert password == "abcdefghijklmnop"

    def select(self, folder, *, readonly):
        assert folder == "INBOX" and readonly
        return "OK", [b"21"]

    def response(self, key):
        assert key == "UIDVALIDITY"
        return key, [b"7"]

    def uid(self, command, *args):
        self.commands.append((command, args))
        if command == "SEARCH":
            upper = 21 if args[1] == "ALL" else int(args[1].split(":")[1])
            return "OK", [b" ".join(str(uid).encode() for uid in range(1, upper + 1))]
        if "HEADER.FIELDS" in args[1]:
            return "OK", [
                part
                for uid in args[0].split(",")
                for part in [
                    (b"1 (BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {54}", self.raw),
                    f" UID {uid} RFC822.SIZE 61)".encode(),
                ]
            ]
        if args[1] == "(RFC822.SIZE)":
            size = len(self.raw) if args[0] == "21" else MAX_BYTES + 1
            return "OK", [f"1 (RFC822.SIZE {size})".encode()]
        assert args[1].startswith("(BODY.PEEK[]")
        return "OK", [(b"1 (BODY[] {61}", self.raw), b")"]

    def logout(self):
        self.commands.append(("LOGOUT", ()))


def test_connected_inbox(api, monkeypatch):
    monkeypatch.setattr(mailbox.imaplib, "IMAP4_SSL", GmailStub)
    monkeypatch.setattr(GmailStub, "commands", [])
    credentials = {"email": "person@example.com", "app_password": "abcd efgh ijkl mnop"}
    path = "/api/v1/inbox"
    page = api.post(f"{path}/messages", json=credentials).json()
    assert [item["uid"] for item in page["messages"]] == list(range(21, 1, -1))
    assert page["messages"][0]["subject"] == "Example"
    assert page["next_before"] == 2
    older = api.post(
        f"{path}/messages", json={**credentials, "before": 2, "mailbox_version": 7}
    ).json()
    assert [item["uid"] for item in older["messages"]] == [1]
    assert older["next_before"] is None

    analysis = {**credentials, "uid": 21, "mailbox_version": 7}
    assert api.post(f"{path}/analyses", json={**analysis, "mailbox_version": 8}).status_code == 409
    assert api.post(f"{path}/analyses", json={**analysis, "uid": 20}).status_code == 413
    assert not any("BODY.PEEK[]" in str(args) for _, args in GmailStub.commands)
    response = api.post(f"{path}/analyses", json=analysis)
    assert response.status_code == 201
    report = response.json()
    assert report["mode"] == "offline"
    assert report["summary"]["subject"] == "Submitted email"
    assert api.get(f"/api/v1/analyses/{report['analysis_id']}").status_code == 200
    assert GmailStub.commands[-1][0] == "LOGOUT"

    monkeypatch.setattr(GmailStub, "reject_login", True)
    failed = api.post(f"{path}/messages", json=credentials)
    assert failed.status_code == 401
    assert "Private provider error" not in failed.text
    assert "abcd" not in failed.text
