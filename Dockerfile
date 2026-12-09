# syntax=docker/dockerfile:1.7

# ---- Stage 1: Builder (Python 3.12 + uv 锁定依赖) ----
FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /uvx /bin/

ARG UV_INDEX_URL=""
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# 先仅复制依赖声明文件以最大化利用 Docker 构建层缓存
COPY pyproject.toml uv.lock ./
RUN if [ -n "$UV_INDEX_URL" ]; then \
      UV_DEFAULT_INDEX="$UV_INDEX_URL" uv sync --frozen --no-dev --no-install-project; \
    else \
      uv sync --frozen --no-dev --no-install-project; \
    fi

# 再复制源码安装项目包
COPY README.md ./
COPY src ./src
RUN if [ -n "$UV_INDEX_URL" ]; then \
      UV_DEFAULT_INDEX="$UV_INDEX_URL" uv sync --frozen --no-dev --no-editable; \
    else \
      uv sync --frozen --no-dev --no-editable; \
    fi

# ---- Stage 2: Runtime (myclaude-core / myclaude-web 通用非 root 镜像) ----
FROM python:3.12-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      git \
      tini \
    && rm -rf /var/lib/apt/lists/*

# 创建固定 UID/GID 1000 的非特权账号并预建挂载点，避免卷权限冲突
RUN groupadd --gid 1000 myclaude \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash myclaude \
    && mkdir -p /app /data/myclaude /workspaces \
    && chown -R myclaude:myclaude /app /data/myclaude /workspaces

WORKDIR /app
COPY --from=builder --chown=myclaude:myclaude /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    MYCLAUDE_HOST="0.0.0.0" \
    MYCLAUDE_PORT="7437" \
    MYCLAUDE_DATA_DIR="/data/myclaude" \
    MYCLAUDE_WORKSPACES_DIR="/workspaces" \
    MYCLAUDE_LOG_FILE="" \
    MYCLAUDE_LOG_FORMAT="json"

USER myclaude

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["myclaude-core"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["env", "MYCLAUDE_HOST=127.0.0.1", "myclaude", "ping"]

# ---- Stage 3: Sandbox (独立无密钥命令执行沙箱，内置 bubblewrap) ----
FROM runtime AS sandbox

USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
      bubblewrap \
    && rm -rf /var/lib/apt/lists/*
USER myclaude

ENV MYCLAUDE_SANDBOX_HOST="0.0.0.0" \
    MYCLAUDE_SANDBOX_PORT="7438" \
    MYCLAUDE_SANDBOX_REQUIRE_BWRAP="true" \
    MYCLAUDE_SANDBOX_ALLOW_NETWORK="false"

CMD ["myclaude-sandbox"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:7438/healthz', timeout=3)"]
