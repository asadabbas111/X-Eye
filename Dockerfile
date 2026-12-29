FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential pkg-config libmagic1 libseccomp2 libewf-dev libtsk-dev \
    tesseract-ocr tesseract-ocr-eng sleuthkit libarchive-tools unar \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 xeye \
    && install -d -o xeye -g xeye /data /data/data /data/public
WORKDIR /app
COPY requirements*.txt ./
RUN pip install --no-cache-dir -r requirements-runtime.txt -r requirements-phase2b.txt
COPY . .
USER xeye
EXPOSE 8000
CMD ["uvicorn", "xeye.api:app", "--host", "0.0.0.0", "--port", "8000"]
