"""Explicit trusted fixtures and binding-aware clients for legacy regressions.

These helpers perform the new caller protocol; raw-boundary rejection tests use
the real service and raw TestClient instead.
"""

from functools import wraps

from fastapi.testclient import TestClient

from astra_coder.auth import StaticPrincipalResolver, authenticated
from astra_coder.policy import Actor
from astra_coder.service import TaskService


def principal(**values: str) -> Actor:
    return authenticated(StaticPrincipalResolver(Actor(**values)), None)


def bound(method):
    @wraps(method)
    def call(self, actor, task_id, *args, **kwargs):
        kwargs.setdefault("binding", self.binding(actor, task_id, method.__name__))
        return method(self, actor, task_id, *args, **kwargs)

    return call


class BoundTestService(TaskService):
    approve = bound(TaskService.approve)
    deny = bound(TaskService.deny)
    cancel = bound(TaskService.cancel)
    request_execution = bound(TaskService.request_execution)


class BoundTestClient(TestClient):
    def post(self, url, **kwargs):
        operation = str(url).rsplit("/", 1)[-1]
        if operation in {"approve", "deny", "cancel", "execute"} and str(url).startswith("/tasks/"):
            name = "request_execution" if operation == "execute" else operation
            headers = dict(kwargs.get("headers") or {})
            response = self.get(str(url).rsplit("/", 1)[0] + "/binding/" + name, headers=headers)
            if response.status_code == 200:
                headers["X-Astra-Binding"] = response.json()["binding"]
            kwargs["headers"] = headers
        return super().post(url, **kwargs)
