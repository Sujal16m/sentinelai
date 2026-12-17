FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# Pre-build the vector DB at image build time (add --attack for the full MITRE ATT&CK corpus)
RUN python -m scripts.ingest_kb || echo "KB ingest skipped; run it inside the container"
EXPOSE 8501
CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.port=8501"]
# docker build -t sentinelai . && docker run --env-file .env -p 8501:8501 sentinelai
