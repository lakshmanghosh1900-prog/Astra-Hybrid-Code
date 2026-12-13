export MYPYPATH=src TMPDIR=/tmp RUFF_CACHE_DIR=/tmp/stage12-ruff
export PATH="$PWD/.venv-linux/bin:$PATH"
mkdir -p /tmp/stage12
pytest -rs > /tmp/stage12/pytest.log 2>&1
echo PYTEST_EXIT=$?
tail -8 /tmp/stage12/pytest.log
ruff check . > /tmp/stage12/ruff.log 2>&1
echo RUFF_EXIT=$?
cat /tmp/stage12/ruff.log
ruff format --check . > /tmp/stage12/format.log 2>&1
echo FORMAT_EXIT=$?
cat /tmp/stage12/format.log
mypy --cache-dir /tmp/stage12-mypy > /tmp/stage12/mypy.log 2>&1
echo MYPY_EXIT=$?
cat /tmp/stage12/mypy.log
git -c core.autocrlf=true diff --check > /tmp/stage12/diff.log 2>&1
echo DIFF_EXIT=$?
cat /tmp/stage12/diff.log
