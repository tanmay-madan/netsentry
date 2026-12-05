FROM python:3.12-slim

# LightGBM needs OpenMP
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
# download NSL-KDD and train the production model into the image (~30 s)
RUN PYTHONPATH=src python -c "from netsentry.train import train_and_save; train_and_save()"

ENV PYTHONPATH=src PORT=7860
EXPOSE 7860
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:${PORT}/health')"
CMD ["sh", "-c", "uvicorn netsentry.api:app --host 0.0.0.0 --port ${PORT}"]
