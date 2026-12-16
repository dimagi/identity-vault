# The vault worker image. One image runs the worker, operator tasks and migrations (manage.py).
FROM python:3.13-slim

COPY --from=ghcr.io/astral-sh/uv:0.12.23 /uv /usr/local/bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY manage.py ./
COPY identity_vault ./identity_vault

# Runs as an unprivileged user. /keys is only used by the local key provider (compose's volume).
RUN useradd --system --uid 10001 --no-create-home vault && mkdir /keys && chown vault /keys
USER vault

CMD ["python", "manage.py", "vault_selfcheck"]
