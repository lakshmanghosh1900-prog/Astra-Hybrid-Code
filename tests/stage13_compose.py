"""Run the Stage 13 contract in an isolated copy of the Compose stack."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import pytest

from stage13_fixtures import REPO_ROOT, TOKENS, build_stage13_fixture

_run = partial(subprocess.run, cwd=REPO_ROOT, capture_output=True, text=True, timeout=30)


def docker_client() -> str | None:
    for binary in ("docker", "docker.exe"):
        client = shutil.which(binary)
        if client and _run([client, "info", "--format", "{{.OSType}}"]).stdout.strip() == "linux":
            return client
    return None


def docker_socket_gid() -> int:
    """Return the host docker socket group so the worker can reach the engine."""
    try:
        return Path("/var/run/docker.sock").stat().st_gid
    except OSError:
        return 0


def _build_context(context: Path) -> None:
    context.mkdir()
    for name in (
        "Dockerfile",
        "pyproject.toml",
        "requirements.lock",
        "security-requirements.lock",
        "README.md",
        "scripts/gitleaks-scan.sh",
        "demo/verification/test_contract.py",
        "tests/stage13_probe.py",
    ):
        (context / name).parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(REPO_ROOT / name, context / name)
    for path in (REPO_ROOT / "src/astra_coder").rglob("*.py"):
        destination = context / path.relative_to(REPO_ROOT)
        destination.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(path, destination)
    if os.environ.get("ASTRA_STAGE13_CACHED_RUNTIME") == "1":
        (context / "Dockerfile").write_text(
            "FROM astra-stage13-check:worker AS worker\nCOPY . /app/\n"
            "FROM astra-stage13-check:api AS probe\nCOPY . /app/\n",
            encoding="utf-8",
        )


def run_compose(client: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Docker Desktop can remount /mnt/c while bring-up runs, leaving the
    # process cwd dentry stale (getcwd raises ENOENT). Re-anchor in finally.
    origin = Path.cwd()

    _, root, repo = build_stage13_fixture(tmp_path, monkeypatch)
    project = f"stage13-{uuid4().hex}"
    image = f"{project}-api:local"
    with TemporaryDirectory(dir=REPO_ROOT, prefix=".stage13-") as directory:
        work = Path(directory)
        base = f"./{work.name}"
        _build_context(work / "build")
        shutil.copytree(repo, work / "repo")
        fixture = work / "fixture"
        shutil.copytree(root, fixture, ignore=shutil.ignore_patterns(repo.name))
        for name in ("trusted-keys.json", "trusted-approvers.json"):
            shutil.copyfile(tmp_path / name, fixture / name)
        trust = {
            "ASTRA_REA_TRUSTED_KEYS_PATH": "/repositories/trusted-keys.json",
            "ASTRA_REA_APPROVER_REGISTRY_PATH": "/repositories/trusted-approvers.json",
        }
        gates = [
            {
                "name": "tests",
                "argv": [
                    "python",
                    "-I",
                    "-m",
                    "pytest",
                    "-q",
                    "-p",
                    "no:cacheprovider",
                    "--rootdir=/app/demo/verification",
                    "/app/demo/verification/test_contract.py",
                ],
                "timeout_seconds": 45,
            }
        ]
        services = {
            "dashboard": {"image": f"{project}-dashboard:local"},
            "api-data-init": {"image": image},
            "api": {
                "image": image,
                "build": {"context": f"{base}/build", "target": "probe"},
                "environment": {
                    **trust,
                    "ASTRA_AUTH_MODE": "tokens",
                    "ASTRA_AUTH_TOKENS": json.dumps(
                        {uuid4().hex: actor for actor in TOKENS.values()}
                    ),
                },
            },
            "workspace-seed": {
                "image": image,
                "volumes": [f"{base}/fixture:/fixture:ro"],
                "command": [
                    "sh",
                    "-ec",
                    "cp -R /fixture/. /repositories/ && python -m astra_coder.seed_workspace",
                ],
            },
            "worker": {
                "image": f"{project}-worker:local",
                "build": {"context": f"{base}/build"},
                "environment": {
                    **trust,
                    "ASTRA_REA_ACTOR_ID": "admin",
                    "ASTRA_REA_ACTOR_ROLE": "HUMAN_APPROVER",
                    "ASTRA_WORKER_PLAN_MODE": "structured",
                    "ASTRA_SANDBOX_IMAGE": image,
                    "ASTRA_WORKER_GATES_JSON": json.dumps(gates),
                },
            },
        }
        (work / "compose.json").write_text(json.dumps({"services": services}), encoding="utf-8")
        (work / "test.env").write_text(
            f"ASTRA_API_PORT=0\n"
            f"ASTRA_WORKSPACE_VOLUME={project}-repo\n"
            f"ASTRA_SOURCE_REPO={base}/repo\n"
            f"ASTRA_DOCKER_GID={docker_socket_gid()}\n",
            encoding="utf-8",
        )
        env = {name: value for name, value in os.environ.items() if not name.startswith("ASTRA_")}
        env.update(ASTRA_DASHBOARD_PORT="0", COMPOSE_PARALLEL_LIMIT="1")
        command = [
            client,
            "compose",
            "-p",
            project,
            "--env-file",
            f"{base}/test.env",
            "-f",
            "docker-compose.yml",
            "-f",
            f"{base}/compose.json",
            "--profile",
            "worker",
        ]

        def compose(*args: str) -> str:
            result = _run([*command, *args], timeout=900, env=env)
            if result.returncode:
                error = (result.stderr or result.stdout)[-1500:]
                if args[0] == "exec":
                    error += compose("logs", "--tail", "6", "api", "worker")
                pytest.fail(f"Compose {args[0]} exited {result.returncode}: {error}", pytrace=False)
            return result.stdout

        try:
            config = json.loads(compose("config", "--format", "json"))
            assert config["networks"]["backend"]["internal"] is True
            assert config["services"]["dashboard"]["user"] == "1000:1000"
            for name, service in config["services"].items():
                assert service["read_only"], name
                assert "ALL" in service["cap_drop"], name
                assert "no-new-privileges:true" in service["security_opt"], name
                assert 0 < float(service["cpus"]) <= 1, name
                assert 0 < int(service["mem_limit"]) <= 1024**3, name
                assert 0 < service["pids_limit"] <= 256, name
                if name in {"api-data-init", "workspace-seed"}:
                    assert service["network_mode"] == "none", name
                for port in service.get("ports", []):
                    assert port["host_ip"] == "127.0.0.1", name
            apps = ("api", "worker", "dashboard")
            compose("build", *apps)
            compose("up", "-d", "--no-build", "--pull", "never", "--wait", *apps)
            backend = config["networks"]["backend"]["name"]
            assert (
                _run(
                    [client, "network", "inspect", "--format", "{{.Internal}}", backend]
                ).stdout.strip()
                == "true"
            )
            for app in apps:
                cid = compose("ps", "-q", app).strip()
                assert cid

                def field(template: str, cid: str = cid) -> str:
                    result = _run([client, "inspect", "--format", template, cid])
                    result.check_returncode()
                    return result.stdout.strip()

                host = json.loads(field("{{json .HostConfig}}"))
                assert host["ReadonlyRootfs"] and "ALL" in host["CapDrop"]
                assert "no-new-privileges:true" in host["SecurityOpt"]
                assert 0 < host["NanoCpus"] <= 10**9
                assert 0 < host["Memory"] <= 1024**3
                assert 0 < host["PidsLimit"] <= 256
                networks = {backend}
                if app != "worker":
                    networks.add(config["networks"][f"{app}-loopback"]["name"])
                assert set(json.loads(field("{{json .NetworkSettings.Networks}}"))) == networks
                assert compose("exec", "-T", app, "id", "-u").strip() == (
                    "1000" if app == "dashboard" else "10001"
                )
            print(compose("exec", "-T", "api", "python", "/app/tests/stage13_probe.py"))
        finally:
            try:
                compose("down", "--volumes", "--remove-orphans", "--timeout", "10")
                _run(
                    [
                        client,
                        "image",
                        "rm",
                        image,
                        f"{project}-worker:local",
                        f"{project}-dashboard:local",
                    ]
                )
            finally:
                os.chdir(origin)
