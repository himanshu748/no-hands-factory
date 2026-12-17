# Stage 3 — Exposure service

Build and run:

```bash
docker build -t exposure-stage3 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage3
```

For Stage-3 checks in this repository, build from `stage-3/`:

```bash
docker build -t exposure-stage3 /home/ubuntu/band-work/result/stage-3
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage3
```

Health check:

```bash
curl -sS http://127.0.0.1:8080/health
```

