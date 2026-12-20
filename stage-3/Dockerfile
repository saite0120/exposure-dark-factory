FROM python:3.12-slim

WORKDIR /app
COPY app.py /app/app.py
COPY dashboard.html /app/dashboard.html
RUN mkdir -p /data

ENV DATA_DIR=/data
EXPOSE 8080
CMD ["python", "/app/app.py"]
