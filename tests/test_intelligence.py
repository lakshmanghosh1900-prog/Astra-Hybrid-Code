from pathlib import Path

import pytest

from astra_coder.intelligence import ContextBudgeter, ContextItem, RepositoryIndexer


def test_transitive_impact_and_incremental_graph(tmp_path: Path) -> None:
    pkg = tmp_path / "src/pkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").touch()
    core = pkg / "core.py"
    core.write_text("def run(): pass\ndef other(): pass")
    bridge = pkg / "bridge.py"
    bridge.write_text("from .core import (\n run as invoke,\n)\nimport api")
    (tmp_path / "api.py").write_text("import os, pkg.bridge as bridge")
    (tmp_path / "test_api.py").write_text("import api")
    (tmp_path / "other_test.py").write_text("from pkg.core import other")
    (tmp_path / "test_fake.py").write_text("'''\nimport pkg.core\n'''")
    indexer = RepositoryIndexer(tmp_path)
    before = indexer.index()
    source = "src/pkg/core.py"
    impact = indexer.impact(before, source, "run")
    assert impact.affected_modules == ("api.py", "src/pkg/bridge.py", source, "test_api.py")
    assert impact.test_targets == ("test_api.py",)
    assert indexer.impact(before, source).test_targets == ("other_test.py", "test_api.py")
    bridge.write_text("from .core import other")
    updated = indexer.index(before)
    assert updated.changed_paths == ("src/pkg/bridge.py",)
    assert updated.files[source] is before.files[source]
    assert indexer.impact(updated, source, "run").test_targets == ()
    core.unlink()
    removed = indexer.index(updated)
    assert removed.changed_paths == (source,)
    assert removed.graph == indexer.index().graph
    assert all(source not in edges for edges in removed.graph.values())
    assert indexer.impact(updated, source).test_targets == ("other_test.py", "test_api.py")
    core.write_text("def other(): pass")
    assert indexer.index(removed).graph == updated.graph


def test_impact_boundaries(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    external = tmp_path / "outside.py"
    external.touch()
    (root / "alias.py").symlink_to(external)
    (root / "ok.py").touch()
    (root / "test_invalid.py").write_text("from (")
    indexer = RepositoryIndexer(root)
    snapshot = indexer.index()
    assert "alias.py" not in snapshot.files
    assert indexer.impact(snapshot, "ok.py").parse_errors == ("test_invalid.py",)
    for path in ("../outside.py", "alias.py", str(external), "x/../ok.py", "..\\outside.py"):
        with pytest.raises(ValueError):
            indexer.impact(snapshot, path)
    with pytest.raises(ValueError):
        RepositoryIndexer(tmp_path).index(snapshot)


def test_indexer_extracts_symbols_imports_and_incremental_changes(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text(
        "import os\n\nclass App:\n    def run(self):\n        return os.getcwd()\n",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text("hello Astra", encoding="utf-8")
    indexer = RepositoryIndexer(tmp_path)
    first = indexer.index()
    assert first.files["main.py"].symbols[0].name == "App"
    assert first.dependencies["main.py"] == ("os",)
    assert set(first.changed_paths) == {"main.py", "README.md"}

    second = indexer.index(first)
    assert second.changed_paths == ()
    (tmp_path / "main.py").write_text("def changed():\n    return 1\n", encoding="utf-8")
    third = indexer.index(second)
    assert third.changed_paths == ("main.py",)
    assert third.files["main.py"].symbols[0].name == "changed"


def test_search_is_bounded_and_rejects_invalid_regex(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("one\ntarget\ntarget\n", encoding="utf-8")
    indexer = RepositoryIndexer(tmp_path)
    matches = indexer.search("target", max_results=1)
    assert len(matches) == 1
    assert matches[0].line == 2
    with pytest.raises(ValueError):
        indexer.search("[", max_results=2)


def test_context_budgeter_prioritizes_relevance_and_truncates() -> None:
    package = ContextBudgeter().build(
        [
            ContextItem(path="low", content="l" * 40, relevance=0.1),
            ContextItem(path="high", content="h" * 40, relevance=1.0),
        ],
        max_tokens=12,
    )
    assert package.items[0].path == "high"
    assert package.estimated_tokens <= 12
    assert len(package.items[0].content) <= 48
