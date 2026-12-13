"""CLI identity must come from the configured API principal authority."""

import json

import pytest
import typer

from astra_coder import cli
from astra_coder.config import load_settings


def test_cli_uses_configured_token_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = load_settings(
        {
            "ASTRA_AUTH_MODE": "tokens",
            "ASTRA_AUTH_TOKENS": json.dumps(
                {"test-credential": {"actor_id": "trusted", "role": "developer"}}
            ),
        }
    )
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    monkeypatch.setenv("ASTRA_AUTHORIZATION", "Bearer test-credential")
    monkeypatch.setenv("ASTRA_ACTOR_ID", "spoofed")
    monkeypatch.setenv("ASTRA_ACTOR_ROLE", "admin")
    assert cli.actor().actor_id == "trusted"
    assert cli.actor().role == "developer"
    with pytest.raises(typer.BadParameter, match="caller-selected"):
        cli.actor("admin")


@pytest.mark.parametrize("authorization", [None, "Bearer invalid"])
def test_cli_rejects_unauthenticated_role_claims(
    monkeypatch: pytest.MonkeyPatch, authorization: str | None
) -> None:
    monkeypatch.setattr(cli, "load_settings", lambda: load_settings({}))
    monkeypatch.setenv("ASTRA_ACTOR_ROLE", "admin")
    if authorization is None:
        monkeypatch.delenv("ASTRA_AUTHORIZATION", raising=False)
    else:
        monkeypatch.setenv("ASTRA_AUTHORIZATION", authorization)
    with pytest.raises(typer.BadParameter, match="authentication"):
        cli.actor()
