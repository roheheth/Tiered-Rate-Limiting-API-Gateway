# syntax=docker/dockerfile:1.7

ARG PYTHON_IMAGE=python:3.11.18-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af

FROM ${PYTHON_IMAGE} AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Stage 1: Resolve & install exact locked runtime dependencies into /opt/venv
FROM base AS builder

COPY --from=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af /uv /uvx /bin/

ARG EXTRA_NAME=gateway

WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv

RUN --mount=type=cache,target=/root/.cache/uv,sharing=locked \
    uv sync --frozen --no-install-project --no-dev --extra "${EXTRA_NAME}"

# Stage 2: Explicit local development target (reload + dev deps; NEVER default)
FROM base AS dev

COPY --from=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af /uv /uvx /bin/

ARG SERVICE=gateway
ARG EXTRA_NAME=gateway
ARG PORT=5050

ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:$PATH" \
    PORT="${PORT}" \
    APP_ENV=dev \
    UVICORN_RELOAD=true

RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin appuser

WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./

RUN --mount=type=cache,target=/root/.cache/uv,sharing=locked \
    uv sync --frozen --no-install-project --group dev --extra "${EXTRA_NAME}"

RUN mkdir -p /app/logs && chown -R 10001:10001 /app /opt/venv

COPY --chown=10001:10001 shared ./shared
COPY --chown=10001:10001 ${SERVICE} .

USER 10001:10001
EXPOSE ${PORT}

HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; p = os.environ.get('PORT', '5050'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health/ready', timeout=2).read()"]

CMD ["python", "-m", "shared.uvicorn_runner", "--reload"]

# Stage 3 (DEFAULT): Minimal non-root hardened runtime image
FROM base AS runtime

ARG SERVICE=gateway
ARG EXTRA_NAME=gateway
ARG PORT=5050
ARG OCI_SOURCE=https://github.com/roheheth/Tiered-Rate-Limiting-API-Gateway
ARG OCI_REVISION=dev
ARG OCI_VERSION=1.0.0

LABEL org.opencontainers.image.title="custom-api-gateway-${EXTRA_NAME}" \
      org.opencontainers.image.description="Non-root microservice runtime for API Gateway (${EXTRA_NAME})" \
      org.opencontainers.image.source="${OCI_SOURCE}" \
      org.opencontainers.image.revision="${OCI_REVISION}" \
      org.opencontainers.image.version="${OCI_VERSION}" \
      org.opencontainers.image.licenses="MIT"

ENV PATH="/opt/venv/bin:$PATH" \
    PORT="${PORT}" \
    APP_ENV=prod

RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/logs \
    && chown 10001:10001 /app /app/logs

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=10001:10001 shared ./shared
COPY --chown=10001:10001 ${SERVICE} .

USER 10001:10001
EXPOSE ${PORT}

HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; p = os.environ.get('PORT', '5050'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health/ready', timeout=2).read()"]

CMD ["python", "-m", "shared.uvicorn_runner"]
