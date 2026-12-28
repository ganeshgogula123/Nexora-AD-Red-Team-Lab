FROM python:3.12-slim

WORKDIR /app

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt \
    && useradd --uid 65534 --no-create-home --shell /usr/sbin/nologin verifier || true

COPY backend/ ./backend/
COPY data/ ./data/
COPY scripts/ ./scripts/
COPY tests/ ./tests/
COPY frontend/ ./frontend/

USER 65534:65534

CMD ["python", "backend/verify_nexora_model.py"]
