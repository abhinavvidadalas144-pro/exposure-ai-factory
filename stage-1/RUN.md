# Exposure — Stage 1

## Build and Run (Container)

Build the container image and start the service listening on `0.0.0.0:$PORT` (default `8080`):

```sh
docker build -t exposure-stage1 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage1
```

Once ready, `GET http://127.0.0.1:8080/health` returns `200 OK`.

State and idempotency history are persisted via an `fsync`ed append-only WAL at `/data/wal.log` (override directory with `EXPOSURE_DATA_DIR`).

## Run Tests Locally

```sh
go test ./...
```
