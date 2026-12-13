"""Bounded program synthesis from typed examples. Only built-in templates emit code."""

import ast
import hashlib
from collections.abc import Callable
from typing import Any

from astra_coder.agents import Plan, PlanAction

LIBRARY = {
    "pair": (
        "left: int, right: int",
        "int",
        [
            "left + right",
            "left - right",
            "left * right",
            "max(left, right)",
            "min(left, right)",
            "abs(left - right)",
            "left // right if right else 0",
            "left % right if right else 0",
            "-(-left // right) if right else 0",
            "max(0, left - right)",
            "(left + right) // 2",
            "left * right // 100",
            "left + left * right // 100",
            "left - left * right // 100",
            "min(max(left, 0), right)",
            "(left + right) % 24",
            "left * 60 + right",
            "left * 100 + right",
            "left * 1024 + right",
            "left * 7 + right",
            "max(0, right - left)",
            "left // 60 * right",
            "left + right * 2",
        ],
    ),
    "predicate": (
        "left: int, right: int",
        "bool",
        [
            "left >= right",
            "left > right",
            "left <= right",
            "left < right",
            "left == right",
            "left != right",
            "right != 0 and left % right == 0",
            "0 <= left < right",
            "0 < left <= right",
            "0 <= left <= right",
            "left > 0 and right > 0",
            "left % 2 == right % 2",
        ],
    ),
    "text": (
        "text: str",
        "str",
        [
            "text.strip()",
            "text.lower()",
            "text.upper()",
            "text.strip().casefold()",
            "' '.join(text.split())",
            "'-'.join(text.lower().split())",
            "text.title()",
            "text.removeprefix('www.')",
            "text.removesuffix('.csv')",
            "text.partition('@')[0]",
            "text.rpartition('@')[2].lower()",
            "text.rsplit('/', 1)[-1]",
            "text.zfill(5)",
            "text.replace('-', '')",
            "''.join(char for char in text if char.isdigit())",
            "text.partition('?')[0]",
            "text.rstrip('/')",
            "text.lstrip('0') or '0'",
            "text.replace('_', ' ')",
            "text.splitlines()[0] if text else ''",
            "text.strip().upper()",
            "text.replace(',', '.')",
            "text[-4:]",
        ],
    ),
    "aggregate": (
        "values: list[int]",
        "int",
        [
            "sum(values)",
            "len(set(values))",
            "max(values, default=0)",
            "min(values, default=0)",
            "sum(value for value in values if value > 0)",
            "sum(value < 0 for value in values)",
            "sum(values) // len(values) if values else 0",
            "max(values) - min(values) if values else 0",
            "sum(map(abs, values))",
        ],
    ),
    "series": (
        "values: list[int]",
        "list[int]",
        [
            "sorted(values)",
            "sorted(set(values))",
            "list(dict.fromkeys(values))",
            "[value for value in values if value > 0]",
            "values[::-1]",
            "[max(value, 0) for value in values]",
            "sorted(values, reverse=True)",
        ],
    ),
}


def source(family: str, expression: str) -> str:
    parameters, result, _ = LIBRARY[family]
    return f"def solve({parameters}) -> {result}:\n    return {expression}\n"


def propose(family: str, examples: list[list[Any]], context: str, prompt: str) -> Plan:
    if not context:
        raise ValueError("missing solution module")
    try:
        ast.parse(context)
    except SyntaxError as exc:
        raise ValueError("invalid starter syntax") from exc
    for expression in LIBRARY[family][2]:
        content = source(family, expression)
        namespace: dict[str, Callable[..., object]] = {}
        exec(content, namespace)  # noqa: S102
        solve = namespace["solve"]
        if all(solve(*inputs) == expected for inputs, expected in examples):
            payload = {
                "path": "solution.py",
                "content": content,
                "expected_sha256": hashlib.sha256(context.encode()).hexdigest(),
            }
            return Plan(goal=prompt, steps=(PlanAction(tool="write_patch", payload=payload),))
    raise ValueError("no candidate satisfies public examples")
