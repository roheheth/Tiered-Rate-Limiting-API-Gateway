"""Claims linter preventing unsubstantiated superlatives or deprecated claims from drifting back into docs."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent.parent

# Each entry was reviewed against the codebase; reintroducing it in top-level docs/metadata
# without benchmark or architectural evidence fails CI.
BANNED_CLAIMS: dict[str, str] = {
    r"\bhigh[- ]performance\b": "Replace with measured throughput/latency delta from load/BASELINE.md.",
    r"\blow[- ]latency\b": "Replace with exact p50/p95 overhead ms from load/BASELINE.md.",
    r"\bcomprehensive\b": "State exact test counts, coverage percentages, and known gaps instead.",
    r"\bintelligent\b": "Option A renamed the static Redis Lua limiter to tiered token-bucket rate limiting.",
    r"\badaptive\b": "Rate limiter uses static configured tier capacities, not adaptive feedback.",
    r"\bproduction[- ]ready\b": "Single-node Compose stack; document exact assumptions and limitations instead.",
    r"\benterprise\b": "Avoid vague qualifiers; describe specific implemented controls.",
    r"\bzero[- ]downtime\b": "No rolling HA orchestration claim is verified in this repo.",
    r"\bbattle[- ]tested\b": "Avoid unmeasured marketing adjectives.",
}

# Files inspected by the claims linter (evidence ledgers docs/CLAIMS.md and load/BASELINE.md are excluded
# because they audit/quote historical claims alongside measurements).
SCANNED_FILES: tuple[Path, ...] = (
    ROOT / "README.md",
    ROOT / "tests" / "README.md",
    ROOT / "load" / "README.md",
    ROOT / "pyproject.toml",
    ROOT / "Dockerfile",
    ROOT / "Makefile",
    ROOT / "gateway" / "main.py",
)


def test_docs_and_metadata_contain_no_banned_unverified_claims():
    violations: list[str] = []
    for path in SCANNED_FILES:
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for pattern, reason in BANNED_CLAIMS.items():
                if re.search(pattern, line, re.IGNORECASE):
                    rel = path.relative_to(ROOT)
                    violations.append(
                        f"{rel}:{lineno}: matched /{pattern}/ ({reason}) -> {line.strip()}"
                    )

    assert not violations, "Banned claim phrase(s) found:\n" + "\n".join(violations)
