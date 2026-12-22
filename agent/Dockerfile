FROM python:3.13-slim

# git downloads the repositories to scan. A mounted project belongs to another
# user, which git refuses to read unless the folder is marked as safe.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*' \
    && useradd --uid 1001 --create-home zerra \
    && install -d -o zerra /data

WORKDIR /app
COPY agent/requirements.txt agent/requirements.txt
RUN pip install --no-cache-dir -r agent/requirements.txt
COPY agent agent
COPY zerra.yml .

ENV PYTHONUNBUFFERED=1 \
    ZERRA_DB_PATH=/data/zerra.db \
    ZERRA_VAULT_PATH=/data/vault/vault.enc \
    ZERRA_VAULT_SALT_PATH=/data/keys/salt \
    ZERRA_VAULT_SECRET_PATH=/data/keys/secret
VOLUME /data
USER zerra
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=6 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"]

# One worker, because running jobs live in memory.
CMD ["python", "-m", "agent", "serve", "--host", "0.0.0.0"]
