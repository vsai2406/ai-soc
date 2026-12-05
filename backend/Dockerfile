FROM python:3.11-slim

WORKDIR /app
COPY backend/pyproject.toml .
COPY backend/app ./app
COPY knowledge_base ./knowledge_base
COPY samples ./samples
RUN pip install --no-cache-dir .

EXPOSE 8000
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
