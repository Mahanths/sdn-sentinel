# SDN Sentinel - Unified Brain (FastAPI)
FROM python:3.10-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    tcpdump \
    iptables \
    iproute2 \
    procps \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements
COPY brain/backend_requirements.txt .
RUN pip install --no-cache-dir -r backend_requirements.txt

# Copy application code
COPY . .

# Set environment variables
ENV PYTHONPATH=.
ENV API_PORT=5000

# Expose API port
EXPOSE 5000

# Run with Gunicorn for production scaling
CMD ["gunicorn", "-k", "uvicorn.workers.UvicornWorker", "--bind", "0.0.0.0:5000", "brain.api_server:app"]
