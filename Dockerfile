FROM python:3.12-slim-bookworm
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY proxy_manager ./proxy_manager
USER 10001:10001
EXPOSE 8080
CMD ["python", "-m", "proxy_manager"]
