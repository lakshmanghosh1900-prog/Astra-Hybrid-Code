"""W9.7 mobile backend routes: push registry and idempotent write reservation."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.engine import make_url

from ..config import Settings
from ..control_plane import Stage13ControlPlane
from ..mobile_generation import MobileIdentityScope, MobileScopeError
from ..mobile_idempotency import (
    IdempotencyConflict,
    IdempotencyScope,
    ServerIdempotencyStore,
    operation_request_digest,
)
from ..mobile_push import ServerPushRegistry
from ..policy import Actor

_WRITE_ROLES = frozenset({"developer", "operator", "admin"})


class PushRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: Literal["android", "ios"]
    device_token_digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class PushRegistrationView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    identity_id: str
    platform: Literal["android", "ios"]
    device_token_digest: str
    endpoint: str
    registered: bool
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class PushDeregistrationView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    identity_id: str
    device_token_digest: str
    unbound: bool
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class MobileWriteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload_digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class MobileWriteView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    identity_id: str
    operation: str
    idempotency_key: str
    payload_digest: str
    accepted: bool
    replayed: bool
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


def _mobile_db_path(settings: Settings, suffix: str) -> Path | str:
    url = make_url(settings.database_url)
    if url.get_backend_name() != "sqlite":
        raise RuntimeError("mobile persistence requires a SQLite database URL")
    database = url.database
    if not database or database == ":memory:":
        return ":memory:"
    path = Path(database)
    return path.with_name(f"{path.name}.{suffix}.sqlite3")


def _scope_for_actor(actor: Actor) -> MobileIdentityScope:
    try:
        return MobileIdentityScope(identity=actor.actor_id, tenant=actor.tenant_id)
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="invalid_actor_scope") from exc


def _audit_mobile_write(
    get_control_plane: Callable[[], Stage13ControlPlane],
    actor: Actor,
    operation: str,
    idempotency_key: str,
    payload_digest: str,
    decision: str,
) -> None:
    audit = get_control_plane().service.audit
    audit.append(
        actor=actor.actor_id,
        action="mobile_write",
        target=f"{actor.tenant_id}/{actor.actor_id}/{operation}",
        decision=decision,
        metadata={
            "tenant_id": actor.tenant_id,
            "identity_id": actor.actor_id,
            "operation": operation,
            "idempotency_key": idempotency_key,
            "payload_digest": payload_digest,
            "replayed": decision == "replayed",
        },
    )


def add_mobile_routes(
    api: FastAPI,
    get_control_plane: Callable[[], Stage13ControlPlane],
    actor_from_authorization: Callable[[str | None], Actor],
    settings: Settings,
) -> None:
    push_path = _mobile_db_path(settings, "push")
    idempotency_path = _mobile_db_path(settings, "idempotency")
    registry = ServerPushRegistry(push_path)
    idempotency = ServerIdempotencyStore(idempotency_path)

    def resolve_actor(authorization: str | None) -> Actor:
        return actor_from_authorization(authorization)

    def require_scope(actor: Actor) -> MobileIdentityScope:
        return _scope_for_actor(actor)

    @api.post(
        "/api/push/registrations",
        response_model=PushRegistrationView,
        status_code=201,
    )
    def register_push(
        request: PushRegisterRequest,
        authorization: str | None = Header(default=None),
    ) -> PushRegistrationView:
        actor = resolve_actor(authorization)
        scope = require_scope(actor)
        try:
            record = registry.register(scope, request.platform, request.device_token_digest)
        except MobileScopeError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return PushRegistrationView(
            tenant_id=scope.tenant,
            identity_id=scope.identity,
            platform=record.platform,
            device_token_digest=record.device_token_digest,
            endpoint=record.endpoint,
            registered=record.registered,
        )

    @api.get("/api/push/registrations", response_model=list[PushRegistrationView])
    def list_push(
        authorization: str | None = Header(default=None),
    ) -> list[PushRegistrationView]:
        actor = resolve_actor(authorization)
        scope = require_scope(actor)
        return [
            PushRegistrationView(
                tenant_id=scope.tenant,
                identity_id=scope.identity,
                platform=record.platform,
                device_token_digest=record.device_token_digest,
                endpoint=record.endpoint,
                registered=record.registered,
            )
            for record in registry.registrations(scope)
        ]

    @api.delete(
        "/api/push/registrations/{device_token_digest}",
        response_model=PushDeregistrationView,
    )
    def deregister_push(
        device_token_digest: str,
        authorization: str | None = Header(default=None),
        x_astra_platform: Literal["android", "ios"] | None = Header(default=None),
    ) -> PushDeregistrationView:
        actor = resolve_actor(authorization)
        scope = require_scope(actor)
        try:
            removed = registry.deregister(scope, device_token_digest, platform=x_astra_platform)
        except MobileScopeError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if removed == 0:
            raise HTTPException(status_code=404, detail="push registration not found")
        return PushDeregistrationView(
            tenant_id=scope.tenant,
            identity_id=scope.identity,
            device_token_digest=device_token_digest,
            unbound=True,
        )

    @api.post(
        "/api/mobile/writes/{operation}",
        response_model=MobileWriteView,
        status_code=201,
    )
    def mobile_write(
        operation: str,
        request: MobileWriteRequest,
        response: Response,
        idempotency_key: str = Header(alias="Idempotency-Key"),
        authorization: str | None = Header(default=None),
    ) -> MobileWriteView:
        actor = resolve_actor(authorization)
        if actor.role not in _WRITE_ROLES:
            raise HTTPException(status_code=403, detail="forbidden")
        scope = require_scope(actor)
        try:
            request_digest = operation_request_digest(operation, request.payload_digest)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="invalid_operation") from exc
        try:
            outcome = idempotency.execute(
                _idempotency_scope(scope),
                operation,
                idempotency_key,
                request_digest,
                lambda: {
                    "accepted": True,
                    "operation": operation,
                    "payload_digest": request.payload_digest,
                },
            )
        except IdempotencyConflict as exc:
            raise HTTPException(status_code=409, detail=exc.code) from exc
        except MobileScopeError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        decision = "replayed" if outcome.replayed else "created"
        _audit_mobile_write(
            get_control_plane,
            actor,
            operation,
            idempotency_key,
            request.payload_digest,
            decision,
        )
        response.status_code = 200 if outcome.replayed else 201
        return MobileWriteView(
            tenant_id=scope.tenant,
            identity_id=scope.identity,
            operation=operation,
            idempotency_key=idempotency_key,
            payload_digest=request.payload_digest,
            accepted=bool(json.loads(outcome.response_json).get("accepted")),
            replayed=outcome.replayed,
        )


def _idempotency_scope(scope: MobileIdentityScope) -> IdempotencyScope:
    return IdempotencyScope(tenant_id=scope.tenant, identity_id=scope.identity)


__all__ = ["add_mobile_routes"]
