# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
WORKDIR /src
RUN pip install --no-cache-dir uv
COPY pyproject.toml uv.lock README.md ./
COPY core core
COPY gateway gateway
COPY server server
COPY ext ext
# Non-editable: runtime stage copies sources to /app, so editable /src paths break.
# --frozen: honor uv.lock (unpinned resolve pulled otel 1.46, which breaks FastAPI telemetry).
RUN uv sync --frozen --all-packages --no-dev --no-editable

FROM python:3.12-slim
RUN useradd -u 10001 -m facet && apt-get update && apt-get install -y --no-install-recommends libpq5 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/.venv /app/.venv
COPY --from=build /src/core /app/core
COPY --from=build /src/gateway /app/gateway
COPY --from=build /src/server /app/server
COPY --from=build /src/ext /app/ext
COPY --from=build /src/pyproject.toml /app/pyproject.toml
ENV PATH="/app/.venv/bin:$PATH" \
    FACET_DATA=/data \
    FACET_DATA_DIR=/data \
    PYTHONUNBUFFERED=1
RUN mkdir -p /data && chown -R facet:facet /data /app
USER facet
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"
CMD ["python", "-m", "facet_server.cli", "server", "--host", "0.0.0.0", "--port", "8080", "--data-dir", "/data"]
