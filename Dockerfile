FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app NETPULSE_WEB_HOST=0.0.0.0 NETPULSE_NO_BROWSER=1
WORKDIR /app

RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends iputils-ping procps \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt requirements-dev.txt ./
RUN python -m pip install --no-cache-dir --disable-pip-version-check -r requirements.txt -r requirements-dev.txt
COPY . .

# Runtime data (config.json, network_stats.db, logs, backups) lives in the volume.
RUN mkdir -p /data && addgroup --system netpulse && adduser --system --ingroup netpulse --home /data netpulse
RUN chown -R netpulse:netpulse /data
WORKDIR /data
USER netpulse
VOLUME ["/data"]
EXPOSE 8770

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8770/healthz', timeout=3).status)"

CMD ["python", "-X", "utf8", "-m", "netpulse", "--port", "8770"]
