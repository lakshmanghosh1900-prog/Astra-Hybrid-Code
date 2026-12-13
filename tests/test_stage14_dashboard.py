from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from astra_coder.api import create_app
from astra_coder.git_safety import GitSafety
from stage13_fixtures import build_stage13_fixture


def headers(role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {role}-token"}


def test_dashboard_api_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, root, repo = build_stage13_fixture(tmp_path, monkeypatch)
    with TestClient(create_app(settings=settings)) as client:
        tasks = "/api/v1/tasks"
        assert client.get(tasks).status_code == 401
        body = {"prompt": "Check documentation", "repo_path": str(repo), "risk": "T2"}
        created = client.post(tasks, headers=headers("admin"), json=body)
        assert created.status_code == 201, created.text
        assert created.json()["state"] == "awaiting_approval", created.text
        path = tasks + "/" + created.json()["id"]
        assert client.get(path + "/diff", headers=headers("viewer")).status_code == 404
        workspace = GitSafety(repo).create_worktree(created.json()["id"])
        (workspace.path / "tracked.txt").write_text("reviewed\n", encoding="utf-8")
        diff = client.get(path + "/diff", headers=headers("viewer"))
        assert diff.status_code == 200 and "+reviewed" in diff.json()["diff"]
        for role in ("viewer", "developer", "reviewer", "operator", "admin"):
            auth = headers(role)
            assert client.get("/api/v1/session", headers=auth).json()["role"] == role
            assert client.get(tasks, headers=auth).json() == [created.json()]
            expected = 403 if role in ("viewer", "developer") else 200
            assert client.get("/api/v1/audit/events", headers=auth).status_code == expected
            if role in ("viewer", "developer", "reviewer"):
                for action in ("approve", "deny", "cancel"):
                    assert client.post(f"{path}/{action}", headers=auth, json={}).status_code == 403
        assert (
            client.get(path + "/result", headers=headers("viewer")).json()["execution"]
            == "Not queued"
        )
        assert client.post(path + "/approve", headers=headers("admin"), json={}).status_code == 403
        operator = headers("operator")
        assert client.post(path + "/approve", headers=operator, json={}).status_code == 403
        approved = client.post(path + "/approve", headers=operator, json={"approver_id": "ops-1"})
        assert approved.status_code == 200, approved.text
        assert approved.json()["state"] == "context_built"
        admin = headers("admin")
        assert client.post(path + "/cancel", headers=admin, json={}).json()["state"] == "cancelled"
        stream = client.get(path + "/events", headers={**admin, "Last-Event-ID": "1"})
        assert (
            stream.status_code == 200 and "id: 2\n" in stream.text and "id: 1\n" not in stream.text
        )
        second = client.post(tasks, headers=operator, json={**body, "approver_id": "ops-1"})
        deny = tasks + "/" + second.json()["id"] + "/deny"
        assert client.post(deny, headers=admin, json={"reason": " "}).status_code == 403
        assert (
            client.post(deny, headers=admin, json={"reason": "unsafe"}).json()["state"] == "blocked"
        )
        assert client.get("/api/v1/audit/verify", headers=admin).json()["verified"] is True
        (root / "authorization.json").write_text("{}", encoding="utf-8")
        assert client.get(tasks, headers=admin).status_code == 403
