FROM golang:1.27.1-alpine AS build

ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download
COPY cmd/server/main.go ./cmd/server/
COPY internal/ ./internal/
RUN go build -trimpath -o /out/server ./cmd/server

FROM alpine:3.23

RUN addgroup -S -g 10001 backend \
    && adduser -S -D -H -u 10001 -G backend backend \
    && mkdir /data \
    && chown 10001:10001 /data \
    && chmod 0700 /data

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/server /usr/local/bin/server

USER 10001:10001
EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/server"]
CMD ["-addr", "0.0.0.0:8080", "-data", "/data"]
