# Stage 1 — Exposure service

Build and run:

```bash
docker build -t exposure-stage1 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage1
```

Health check:

```bash
curl -sS http://127.0.0.1:8080/health
```

