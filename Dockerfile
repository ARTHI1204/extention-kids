FROM python:3.10-slim
WORKDIR /app

# install minimal build deps
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*

COPY app/ ./app/
COPY app/requirements.txt ./app/requirements.txt
RUN pip install --upgrade pip
RUN pip install -r app/requirements.txt

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
