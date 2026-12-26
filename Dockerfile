FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY server ./server
COPY site ./site

RUN useradd --system sentinel
USER sentinel
EXPOSE 8000

# One process with threads: the login limiter and incident lock live in memory.
CMD ["gunicorn", "--workers", "1", "--threads", "8", "--bind", "0.0.0.0:8000", "server:create_app()"]
