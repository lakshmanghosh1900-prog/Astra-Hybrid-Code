# W7 reconciliation — December 14, 2026

**PASS — W7 CLOSED, BASELINE REPRODUCIBLE**

## Verified baseline

The final run on `stage13-control-plane` tested `f3dfff22b7bad4780caa50730aba1cc687498fda`. The working tree was clean before and after testing with 0 modified, 0 untracked and 0 deleted files. Git tracks `src/astra_coder/paths.py` in this revision.

api.py restored: 8374 bytes from 2ac0b8c, committed as d5c796a, verified.

Commit `d5c796a` restored 223 lines after snapshot `0469fbb`. The Windows checkout uses CRLF. Git stores 8,151 bytes with LF endings. The blob ID for `src/astra_coder/api.py` matches `2ac0b8c` exactly (`845f67981a4500f7f4117b023abf064d097a3b63`).

## Final verification

The run used Ubuntu on WSL with `.venv-linux`, Docker Desktop, `MYPYPATH=src`, `ASTRA_DATABASE_URL=sqlite:///:memory:`, `ASTRA_STAGE13_CACHED_RUNTIME=1` and process-local Git `core.autocrlf=true`.

| Gate | Result |
| --- | --- |
| `pytest -rs` | 933 passed, 0 failed, 0 skipped, 3 deprecation warnings in 161.87 seconds |
| `ruff check .` | Passed |
| `ruff format --check .` | 136 files already formatted |
| `mypy` | No issues in 70 source files |
| `git diff --check` | Passed |

The full suite included the Stage 13 Docker worker lifecycle. The earlier targeted run on `0469fbb` also passed all 12 cases across the Docker lifecycle, Stage 14 dashboard and Stage 15 benchmarks in 48.78 seconds.

Request signed by Lakshman Ghosh (Human Sovereign Root).
