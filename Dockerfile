# One image: the page and the API on port 7860. Every model step is a call to the Granite
# Switch endpoint, so the image needs no GPU. Settings come from the environment
# (backend/app/settings.py); none are baked in.

# ── The page ──
FROM node:22-slim AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ── The server ──
FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.12.5 /uv /usr/local/bin/uv

# uid 1000, as a Hugging Face Space runs it. It owns only the Hub cache, where the
# checkpoint's adapter contracts are kept.
RUN useradd --create-home --uid 1000 app && mkdir -p /opt/hf && chown app:app /opt/hf
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH \
    HF_HOME=/opt/hf \
    PYTHONUNBUFFERED=1
WORKDIR /app/backend

# Dependencies first, so a code change doesn't reinstall them. The playbook assistant
# searches with BM25; add `--extra dense` and a built index for hybrid retrieval.
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

USER app
COPY backend/app ./app
COPY playbooks /app/playbooks
COPY --from=web /src/frontend/dist /app/frontend/dist

EXPOSE 7860
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:7860/api/health', timeout=4)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "7860", "--proxy-headers"]
