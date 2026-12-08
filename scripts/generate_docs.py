"""Generate and validate README Markdown tables directly from gateway route & rate-limit config."""

from __future__ import annotations

import argparse
import os
import re
import secrets
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
GATEWAY_DIR = ROOT / "gateway"
README_PATH = ROOT / "README.md"

for _p in (str(ROOT), str(GATEWAY_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Allow running standalone (e.g. `make docs-endpoints` or CI) without production secrets in env
os.environ.setdefault("JWT_SECRET", secrets.token_urlsafe(48))
os.environ.setdefault("INTERNAL_AUTH_SECRET", secrets.token_urlsafe(48))
os.environ.setdefault("REDIS_URL", f"redis://:{secrets.token_urlsafe(16)}@127.0.0.1:6379/15")

from middleware.rate_limiter import (  # noqa: E402
    AUTH_RATE_LIMIT_CAPACITY,
    AUTH_RATE_LIMIT_WINDOW_SEC,
    IP_RATE_LIMIT_CAPACITY,
    RATE_LIMIT_FAIL_MODE_AUTH,
    RATE_LIMIT_FAIL_MODE_GENERAL,
    RATE_LIMIT_WINDOW_SEC,
    REVOCATION_FAIL_MODE,
    TIER_LIMITS,
)
from routes.routes_config import ROUTES_CONFIG, classify_operation_access  # noqa: E402

ENDPOINTS_BEGIN = "<!-- BEGIN GENERATED:ENDPOINTS -->"
ENDPOINTS_END = "<!-- END GENERATED:ENDPOINTS -->"
RATE_LIMITS_BEGIN = "<!-- BEGIN GENERATED:RATE_LIMITS -->"
RATE_LIMITS_END = "<!-- END GENERATED:RATE_LIMITS -->"


def generate_endpoints_markdown(routes_config: dict[str, dict[str, Any]] | None = None) -> str:
    """Build the authoritative Endpoint & Access table from built-in routes and ROUTES_CONFIG."""
    cfg_map = ROUTES_CONFIG if routes_config is None else routes_config
    lines = [
        "| Method | Path | Access | Roles | Rate-Limit Class | Upstream |",
        "|---|---|---|---|---|---|",
        "| `GET` | `/`, `/health`, `/health/live`, `/health/ready` | Public | — | `general` (IP) | `gateway` (built-in) |",
        "| `GET` | `/docs`, `/redoc`, `/openapi.json` | Public (`DOCS_ENABLED=true`, default off) | — | `general` (IP) | `gateway` (built-in) |",
    ]
    for prefix in sorted(cfg_map.keys()):
        route_cfg = cfg_map[prefix]
        display_path = (
            f"`{prefix}`" if route_cfg.get("exact") else f"`{prefix}`, `{prefix}/{{path}}`"
        )
        for method, policy in route_cfg["methods"].items():
            info = classify_operation_access(route_cfg, policy)
            roles = info["roles"]
            roles_cell = (
                ", ".join(f"`{r}`" for r in roles) if isinstance(roles, list) and roles else "—"
            )
            lines.append(
                f"| `{method}` | {display_path} | {info['access']} | {roles_cell} | "
                f"`{info['rate_limit_profile']}` | `{info['upstream']}` |"
            )
    lines.append("")
    lines.append(
        "*Default-deny: any unlisted path returns `404 Route not found`, and any unlisted HTTP method returns `405 Method not allowed`.*"
    )
    return "\n".join(lines)


def generate_rate_limits_markdown() -> str:
    """Build the Rate-Limit Buckets and Redis Fail-Mode tables from runtime configuration defaults."""
    lines = [
        "| Scope / Tier | Key Pattern | Default Capacity | Window | Header Reported |",
        "|---|---|---|---|---|",
        f"| IP General (`rate_limit_profile=general`) | `rate_limit:ip:<client_ip>` | `{IP_RATE_LIMIT_CAPACITY}` | `{RATE_LIMIT_WINDOW_SEC}s` | Most restrictive of IP vs user |",
        f"| IP Auth (`/auth/*`) | `auth_limit:ip:<client_ip>` | `{AUTH_RATE_LIMIT_CAPACITY}` | `{AUTH_RATE_LIMIT_WINDOW_SEC}s` | `X-RateLimit-*` + `Retry-After` |",
    ]
    for tier_name in ("free", "premium", "admin"):
        tier_cfg = TIER_LIMITS[tier_name]
        lines.append(
            f"| User Tier `{tier_name}` (protected routes) | `rate_limit:user:<user_id>` | "
            f"`{tier_cfg['capacity']}` | `{tier_cfg['window_sec']}s` | Most restrictive of IP vs user |"
        )

    lines.extend(
        [
            "",
            "| Subsystem When Redis Is Unavailable | Setting | Default Mode | Behavior |",
            "|---|---|---|---|",
            f"| General routes (`IP` & `User` buckets) | `RATE_LIMIT_FAIL_MODE_GENERAL` | `{RATE_LIMIT_FAIL_MODE_GENERAL}` | `{'Fail-open: admit requests while logging throttled warnings' if RATE_LIMIT_FAIL_MODE_GENERAL == 'open' else 'Fail-closed: HTTP 503 + Retry-After'}` |",
            f"| Auth endpoints (`/auth/*`) | `RATE_LIMIT_FAIL_MODE_AUTH` | `{RATE_LIMIT_FAIL_MODE_AUTH}` | `{'Fail-closed: HTTP 503 + Retry-After' if RATE_LIMIT_FAIL_MODE_AUTH == 'closed' else 'Fail-open'}` |",
            f"| JWT revocation check (`jwt:deny` / cutoff) | `REVOCATION_FAIL_MODE` | `{REVOCATION_FAIL_MODE}` | `{'Fail-closed: HTTP 503 + Retry-After' if REVOCATION_FAIL_MODE == 'closed' else 'Fail-open'}` |",
        ]
    )
    return "\n".join(lines)


def _replace_block(text: str, begin_marker: str, end_marker: str, body: str) -> str:
    pattern = re.compile(
        rf"({re.escape(begin_marker)}\r?\n)(?:.*?\r?\n)?({re.escape(end_marker)})",
        re.DOTALL,
    )
    if not pattern.search(text):
        raise ValueError(f"Markers {begin_marker!r} / {end_marker!r} not found in {README_PATH}")
    return pattern.sub(rf"\g<1>{body}\n\g<2>", text, count=1)


def render_updated_readme(readme_text: str) -> str:
    updated = _replace_block(
        readme_text, ENDPOINTS_BEGIN, ENDPOINTS_END, generate_endpoints_markdown()
    )
    return _replace_block(
        updated, RATE_LIMITS_BEGIN, RATE_LIMITS_END, generate_rate_limits_markdown()
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--print", action="store_true", help="Print generated Markdown tables")
    mode.add_argument("--write", action="store_true", help="Update README.md in place")
    mode.add_argument("--check", action="store_true", help="Fail if README.md is out of sync")
    args = parser.parse_args()

    if args.write:
        orig = README_PATH.read_text(encoding="utf-8")
        new_text = render_updated_readme(orig)
        README_PATH.write_text(new_text, encoding="utf-8")
        return 0

    if args.check:
        orig = README_PATH.read_text(encoding="utf-8")
        expected = render_updated_readme(orig)
        if orig.replace("\r\n", "\n") != expected.replace("\r\n", "\n"):
            print(
                "README.md generated sections are out of date. Run `uv run python scripts/generate_docs.py --write`.",
                file=sys.stderr,
            )
            return 1
        return 0

    print("### Endpoints\n")
    print(generate_endpoints_markdown())
    print("\n### Rate Limits\n")
    print(generate_rate_limits_markdown())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
