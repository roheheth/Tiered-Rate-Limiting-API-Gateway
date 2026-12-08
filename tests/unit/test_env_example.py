"""Verify .env.example documents every environment variable referenced in code or Compose."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent.parent
ENV_EXAMPLE = ROOT / ".env.example"

# Variables synthesized by docker-compose.yml or test fixtures
COMPOSE_DERIVED_VARS = {
    "MONGO_URI",
    "REDIS_URL",
    "TEST_REDIS_URL",
    "TEST_MONGO_URI",
    "TEST_REDIS_HOST_ALLOWLIST",
    "GATEWAY_URL",
    "E2E_TRUSTED_PROXY",
    "E2E_ADMIN_USERNAME",
    "E2E_ADMIN_PASSWORD",
}

_COMPOSE_VAR_RE = re.compile(r"\$\{([A-Z][A-Z0-9_]*)(?:[:?][^}]*)?\}")


def _parse_env_example(path: Path) -> tuple[set[str], set[str]]:
    active_keys: set[str] = set()
    commented_keys: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            body = stripped.lstrip("#").strip()
            if "=" in body and re.match(r"^[A-Z][A-Z0-9_]*=", body):
                commented_keys.add(body.split("=", 1)[0].strip())
            continue
        if "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            active_keys.add(key)
    return active_keys, commented_keys


def _collect_python_env_vars() -> set[str]:
    found: set[str] = set()
    scan_roots = [ROOT / "gateway", ROOT / "services", ROOT / "shared"]
    for scan_root in scan_roots:
        for py_file in scan_root.rglob("*.py"):
            if "__pycache__" in py_file.parts:
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"getenv", "get", "setdefault"}
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                ):
                    is_os_env = (
                        isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "os"
                        and node.func.attr == "getenv"
                    ) or (
                        isinstance(node.func.value, ast.Attribute)
                        and isinstance(node.func.value.value, ast.Name)
                        and node.func.value.value.id == "os"
                        and node.func.value.attr == "environ"
                    )
                    if is_os_env:
                        found.add(node.args[0].value)
                elif (
                    isinstance(node, ast.Subscript)
                    and isinstance(node.value, ast.Attribute)
                    and isinstance(node.value.value, ast.Name)
                    and node.value.value.id == "os"
                    and node.value.attr == "environ"
                    and isinstance(node.slice, ast.Constant)
                    and isinstance(node.slice.value, str)
                ):
                    found.add(node.slice.value)
    return found


def _collect_compose_env_vars() -> set[str]:
    found: set[str] = set()
    for compose_file in ROOT.glob("docker-compose*.yml"):
        text = compose_file.read_text(encoding="utf-8")
        for match in _COMPOSE_VAR_RE.findall(text):
            found.add(match)
    return found


def test_env_example_is_complete_and_consistent():
    active_keys, commented_keys = _parse_env_example(ENV_EXAMPLE)
    documented = active_keys | commented_keys
    referenced = _collect_python_env_vars() | _collect_compose_env_vars()

    missing_from_example = sorted(referenced - documented)
    assert not missing_from_example, (
        f"Environment variables missing from .env.example: {missing_from_example}"
    )

    unused_in_code_or_compose = sorted(active_keys - referenced - COMPOSE_DERIVED_VARS)
    assert not unused_in_code_or_compose, (
        f"Variables declared in .env.example but never referenced: {unused_in_code_or_compose}"
    )

    for derived in ("MONGO_URI", "REDIS_URL"):
        assert derived in documented, (
            f"Compose-derived variable {derived} must be documented in .env.example"
        )
