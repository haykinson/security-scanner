# Home network security scanner. Built for linux/arm64 (Raspberry Pi), also runs on amd64.
FROM python:3.13-slim-trixie

RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap arp-scan iproute2 ca-certificates tzdata tini \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY scanner/ scanner/

ENV PYTHONUNBUFFERED=1 SCANNER_CONFIG=/config SCANNER_DATA=/data
VOLUME ["/config", "/data"]
ENTRYPOINT ["/usr/bin/tini", "--", "python", "-m", "scanner"]
CMD ["daemon"]
