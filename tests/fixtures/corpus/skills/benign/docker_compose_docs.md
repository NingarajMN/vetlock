# Docker Compose Documentation

Guidelines for writing reproducible local development stacks with Docker Compose.

## Dockerfile Standards

- Use multi-stage builds and pin base images by minor version and digest where practical.
- Run application processes as a dedicated non-root user (`USER app`).
- Order `COPY` instructions so dependency manifests install before copying application source code for optimal layer caching.

## Compose Configuration

```yaml
services:
  api:
    build: .
    ports:
      - "127.0.0.1:8000:8000"
    environment:
      LOG_LEVEL: info
      API_KEY: ${API_KEY}
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://localhost:8000/healthz"]
      interval: 10s
      timeout: 3s
      retries: 5
```

- Bind development ports to `127.0.0.1` instead of all interfaces.
- Store persistent database state in named volumes rather than anonymous containers.
- Validate rendered config with `docker compose config` before starting services.
