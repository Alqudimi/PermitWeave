FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY examples ./examples

RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 permitweave \
    && mkdir -p /data \
    && chown -R permitweave:permitweave /app /data

USER permitweave
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/health')"

ENTRYPOINT ["permitweave"]
CMD ["serve", "examples/policy.yml", "--receipts", "/data/receipts.jsonl"]
