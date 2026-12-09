FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/krysh-server ./cmd/krysh-server

FROM alpine:3.21
RUN adduser -D -H -u 10001 krysh && mkdir -p /data && chown -R krysh:krysh /data
WORKDIR /app
COPY --from=builder /out/krysh-server /usr/local/bin/krysh-server
VOLUME ["/data"]
ENV KRYSH_LISTEN_ADDR=0.0.0.0:8080
ENV KRYSH_DATA_DIR=/data
EXPOSE 8080
USER krysh
ENTRYPOINT ["/usr/local/bin/krysh-server"]
