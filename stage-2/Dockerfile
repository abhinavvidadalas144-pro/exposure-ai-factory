FROM golang:1.23-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/exposure ./cmd/exposure

FROM alpine:3.21

RUN adduser -D -u 10001 appuser && \
    mkdir -p /data && \
    chown appuser:appuser /data

COPY --from=builder /out/exposure /usr/local/bin/exposure

USER appuser
ENV PORT=8080 \
    EXPOSURE_DATA_DIR=/data

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/exposure"]
