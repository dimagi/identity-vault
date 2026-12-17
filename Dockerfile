# The vault worker image. One image runs the worker, operator tasks and migrations (manage.py).

# Build stage: installs the dependencies into /opt/venv. git fetches identity-protocols, which is
# pinned to a commit; git never reaches the runtime image.
FROM python:3.13-slim AS build

COPY --from=ghcr.io/astral-sh/uv:0.12.23 /uv /usr/local/bin/uv

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH

COPY --from=build /opt/venv /opt/venv

WORKDIR /app
COPY manage.py ./
COPY identity_vault ./identity_vault

# Runs as an unprivileged user. /keys is only used by the local key provider (compose's volume).
RUN useradd --system --uid 10001 --no-create-home vault && mkdir /keys && chown vault /keys
USER vault

CMD ["python", "manage.py", "vault_selfcheck"]
