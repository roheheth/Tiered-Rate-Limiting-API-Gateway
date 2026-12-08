"""PID-1 uvicorn runner reading container runtime settings from environment variables."""

import os
import sys

from shared.log_utils import configure_logging


def main() -> None:
    host = os.getenv("APP_HOST", "0.0.0.0").strip() or "0.0.0.0"  # noqa: S104
    port = os.getenv("PORT", "5050").strip() or "5050"
    workers = os.getenv("UVICORN_WORKERS", "1").strip() or "1"
    graceful = os.getenv("UVICORN_GRACEFUL_SHUTDOWN", "15").strip() or "15"
    forwarded_allow_ips = os.getenv("FORWARDED_ALLOW_IPS", "")
    h11_max = os.getenv("H11_MAX_INCOMPLETE_EVENT_SIZE", "16384").strip() or "16384"

    reload_mode = (
        "--reload" in sys.argv or os.getenv("UVICORN_RELOAD", "").strip().lower() == "true"
    )
    app_env = os.getenv("APP_ENV", "prod").strip().lower()

    if reload_mode or app_env == "dev":
        runner_logger = configure_logging("uvicorn-runner")
        runner_logger.warning("DEV MODE ACTIVE (--reload / dev overlay); do not use in production.")

    args = [
        sys.executable,
        "-m",
        "uvicorn",
        "main:app",
        "--host",
        host,
        "--port",
        port,
        "--http",
        "h11",
        "--no-server-header",
        "--no-access-log",
        "--proxy-headers",
        "--forwarded-allow-ips",
        forwarded_allow_ips,
        "--h11-max-incomplete-event-size",
        h11_max,
        "--timeout-graceful-shutdown",
        graceful,
    ]
    if reload_mode:
        args.append("--reload")
    elif int(workers) > 1:
        args.extend(["--workers", workers])

    os.execvp(sys.executable, args)  # noqa: S606


if __name__ == "__main__":
    main()
