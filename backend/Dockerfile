FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    iptables \
    iproute2 \
    iputils-ping \
    default-mysql-client \
    bash \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend /app/backend
COPY automation /app/automation

RUN mkdir -p /app/automation/backups /app/automation/logs \
    && sed -i 's/\r$//' /app/automation/scripts/*.sh || true \
    && chmod +x /app/automation/scripts/*.sh || true

WORKDIR /app/backend
EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
