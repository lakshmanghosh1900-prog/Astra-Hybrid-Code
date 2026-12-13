export PATH="$PWD/.venv-linux/bin:$PATH"
export MYPYPATH=src
export RUFF_CACHE_DIR=/tmp/stage11-ruff
.venv-linux/bin/ruff check src/astra_coder/context_cost.py tests/test_stage11_context_cost.py --fix
.venv-linux/bin/ruff format src/astra_coder/context_cost.py tests/test_stage11_context_cost.py
.venv-linux/bin/pytest -rs
echo PYTEST_EXIT=$?
.venv-linux/bin/ruff check .
echo RUFF_EXIT=$?
.venv-linux/bin/ruff format --check .
echo FORMAT_EXIT=$?
.venv-linux/bin/mypy --cache-dir /tmp/stage11-mypy
echo MYPY_EXIT=$?
git -c core.autocrlf=true diff --check
echo DIFF_EXIT=$?
