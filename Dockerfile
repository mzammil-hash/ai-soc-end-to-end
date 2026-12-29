FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY playbooks/ ./playbooks/
COPY src/ ./src/
COPY scripts/ ./scripts/

RUN mkdir -p /app/artifacts /app/data /app/docs/figures

# Default command overridden per service in docker-compose.yml
CMD ["python", "scripts/train_and_benchmark.py"]
