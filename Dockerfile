FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
COPY requirements-azure.txt .
ARG INSTALL_AZURE=false
RUN pip install --no-cache-dir -r requirements.txt \
    && if [ "$INSTALL_AZURE" = "true" ]; then \
        pip install --no-cache-dir -r requirements-azure.txt; \
    fi

COPY jsm_assets.py .

WORKDIR /data

ENTRYPOINT ["python3", "/app/jsm_assets.py"]
