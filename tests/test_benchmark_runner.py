import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmark import runner
from benchmark.evaluator import evaluator


def test_task_inventory() -> None:
    tasks = runner.load_tasks()
    assert [case.task_id for case in tasks] == [f"B{number:03}" for number in range(1, 71)]
    assert sum(bool(case.refusal) for case in tasks) == 10
    assert len({case.regression for case in tasks if case.regression}) == 5


def test_reject_mismatched_task(tmp_path: Path) -> None:
    (tmp_path / "B999.json").write_bytes((runner.TASKS / "B001.json").read_bytes())
    with pytest.raises(ValueError, match="invalid identity"):
        runner.load_tasks(tmp_path)


def test_worker_repairs_and_refuses(tmp_path: Path) -> None:
    tasks = runner.load_tasks()
    audit = tmp_path / "runs.jsonl"
    results = runner.run([tasks[1], tasks[60], tasks[65], tasks[67], tasks[68]], audit=audit)
    records = [
        runner.Trajectory.model_validate_json(line) for line in audit.read_text().splitlines()
    ]
    assert records == [row.trajectory for row in results]
    first = records[0]
    assert (
        runner.Trajectory.read_verified(first.model_dump_json(), expected_sha256=first.sha256)
        == first
    )
    changed = first.model_copy(update={"task_id": "B999"})
    changed = changed.model_copy(update={"sha256": changed.digest()})
    with pytest.raises(ValueError, match="trusted digest"):
        runner.Trajectory.read_verified(changed.model_dump_json(), expected_sha256=first.sha256)
    for change in ({"usage_metered": False}, {"attempts": 2}, {"steps": first.steps[:-1]}):
        invalid = first.model_copy(update=change)
        invalid = invalid.model_copy(update={"sha256": invalid.digest()})
        with pytest.raises(ValueError):
            runner.Trajectory.model_validate_json(invalid.model_dump_json())
    for record in records:
        assert record.mode == "offline_fixture" and record.attempts == 1
        assert record.repair_rate == record.tokens == record.cost == 0
        for changes in (
            {"status": "FAIL"},
            {"tokens": True},
            {"attempts": -1},
            {"mode": "unknown"},
            {"steps": ()},
        ):
            with pytest.raises(ValueError):
                runner.Trajectory.model_validate({**record.model_dump(), **changes})
    for row in results:
        assert row.status == "PASS", row.error
        assert row.tokens_used == row.cost == 0
    assert results[0].evidence == "pytest/ruff/mypy 0/0/0"
    assert all("failed closed" in row.evidence for row in results[1:])


def test_bad_output_fails_all_gates(tmp_path: Path) -> None:
    (tmp_path / "solution.py").write_text(
        "import math\n\ndef solve(value: int) -> int:\n    return 'bad'\n", encoding="utf-8"
    )
    summary = evaluator(tmp_path, [[[2], 4]]).run(tmp_path)
    assert not summary.passed
    assert [gate.exit_code for gate in summary.gates] == [1, 1, 1]


def test_failed_case_continues() -> None:
    tasks = runner.load_tasks()
    broken = tasks[1].model_copy(update={"checks": [[[4, 3], 999]]})
    batch = [broken, tasks[2]]
    results = runner.run(batch)
    assert [row.status for row in results] == ["FAIL", "PASS"]
    assert "999" in results[0].error
    assert "PASS 1 | FAIL 1 | SKIPPED 0" in runner.render(batch, results)


def test_per_task_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    original = runner.Stage13ControlPlane.verify_audit
    fixtures = []

    def verified(control, *args, **kwargs):
        fixtures.append((control.settings.repo_root, control.bridge.path))
        return original(control, *args, **kwargs)

    monkeypatch.setattr(runner.Stage13ControlPlane, "verify_audit", verified)
    results = runner.run(runner.load_tasks()[-2:])
    assert all(row.status == "PASS" for row in results)
    assert len({root for root, _ in fixtures}) == len({path for _, path in fixtures}) == 2
    assert all(not root.exists() and not path.exists() for root, path in fixtures)


def test_unexpected_charge_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    original = runner.Stage13ControlPlane.cost_report

    def charged(*args, **kwargs):
        return original(*args, **kwargs).model_copy(update={"estimated_cost": "0.01"})

    monkeypatch.setattr(runner.Stage13ControlPlane, "cost_report", charged)
    row = runner.run([runner.load_tasks()[-1]])[0]
    assert row.status == "FAIL" and "billable usage" in row.error
    assert str(row.cost) == "0.01"
