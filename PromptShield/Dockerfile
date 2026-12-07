FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home --uid 10001 appuser
COPY promptshield ./promptshield
COPY benchmarks ./benchmarks
RUN mkdir /app/data && chown appuser:appuser /app/data
USER appuser
EXPOSE 8000
CMD ["uvicorn", "promptshield.api:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
