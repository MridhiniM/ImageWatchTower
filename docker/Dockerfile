# Image Watchtower: one multi-stage build, two targets.
#   api      FastAPI dashboard + API. No scanner tools.
#   scanner  imgwatch run + Syft + Grype (checksum-verified release binaries).
# Build from the repository root:
#   docker build -f docker/Dockerfile --target api .
# Base images are pinned by index digest (multi-platform: linux/amd64 and linux/arm64).

ARG PYTHON_IMAGE=python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f

FROM ${UV_IMAGE} AS uv

# ---- build the virtualenv (dependencies first, so code changes reuse the layer) ----
FROM ${PYTHON_IMAGE} AS builder
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /src
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

# ---- Syft and Grype, from release archives with pinned SHA-256 -----------------------
FROM ${PYTHON_IMAGE} AS tools
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY scripts/install-tools.sh /usr/local/bin/install-tools.sh
RUN install-tools.sh /opt/tools

# ---- shared runtime ------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS runtime
RUN useradd --uid 10001 --user-group --no-create-home --home-dir /tmp \
      --shell /usr/sbin/nologin imgwatch
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp
WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY alembic.ini ./alembic.ini
COPY migrations ./migrations
# Runs as non-root; the root filesystem is mounted read-only at runtime (compose,
# Kubernetes), with a writable /tmp.
USER 10001:10001

FROM runtime AS api
EXPOSE 8000
# 0.0.0.0 inside the container so the published port works. Publish it on
# 127.0.0.1 only (compose.yaml): there is no login.
CMD ["imgwatch", "serve", "--host", "0.0.0.0", "--port", "8000"]

FROM runtime AS scanner
COPY --from=tools /opt/tools/syft /opt/tools/grype /usr/local/bin/
ENV IMGWATCH_GRYPE_DB_DIR=/var/lib/imgwatch/grype-db
CMD ["imgwatch", "run", "--watchlist", "/etc/imgwatch/watchlist.yaml"]
