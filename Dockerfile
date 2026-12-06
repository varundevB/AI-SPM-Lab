FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AI_SPM_DB_PATH=/data/inventory.sqlite3

WORKDIR /app
RUN --mount=type=bind,source=requirements.txt,target=/tmp/requirements.txt \
    python -m pip install --no-cache-dir -r /tmp/requirements.txt \
    && groupadd --system --gid 10001 aispm \
    && useradd --system --uid 10001 --gid aispm --no-create-home aispm \
    && install -d -m 0700 -o aispm -g aispm /data \
    && install -d -m 0755 -o aispm -g aispm /jobs

COPY --chown=0:0 app/ ./app/
RUN chmod -R go-w /app/app
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=5s --timeout=5s --start-period=5s --retries=12 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=3).close()"]
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
