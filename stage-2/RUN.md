# Stage 2 — Exposure service

Build and run:

```bash
docker build -t exposure-stage2 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage2
```

For Stage-2 checks in this repository, build from `stage-2/`:

```bash
docker build -t exposure-stage2 /home/ubuntu/band-work/result/stage-2
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage2
```

Health check:

```bash
curl -sS http://127.0.0.1:8080/health
```

