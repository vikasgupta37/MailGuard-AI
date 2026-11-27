import pytest
from fastapi.testclient import TestClient
from backend.app.main import app


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + str(tmp_path / "test.db"))
    with TestClient(app) as client:
        token = client.post("/api/v1/session").json()["token"]
        client.headers["Authorization"] = "Bearer " + token
        yield client
