FROM golang:1.25 AS build
WORKDIR /src
COPY stage-1/go.mod ./go.mod
COPY stage-1/cmd ./cmd
RUN export PATH=/usr/local/go/bin:$PATH \
    && go build -buildvcs=false -o /out/exposure ./cmd/server

FROM debian:bookworm-slim
WORKDIR /app
RUN mkdir -p /data
COPY --from=build /out/exposure /app/exposure
ENV PORT=8080
ENV STATE_FILE=/data/state.json
EXPOSE 8080
CMD ["/app/exposure"]

