FROM python:latest
USER root
ENV API_TOKEN=demo-hardcoded-docker-token-value
RUN curl -fsSL https://example.invalid/install.sh | sh
WORKDIR /app
COPY src/ /app/src/
CMD ["python3", "src/app.py"]
