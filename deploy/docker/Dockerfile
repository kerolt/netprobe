# syntax=docker/dockerfile:1
FROM golang:1.25-bookworm AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.BuildDate=${BUILD_DATE}" \
    -o /out/netprobe ./cmd/netprobe

FROM gcr.io/distroless/static-debian12:nonroot
USER 0:0
COPY --from=builder /out/netprobe /usr/local/bin/netprobe
COPY configs/netprobe.example.yaml /etc/netprobe/netprobe.yaml
EXPOSE 9108
ENTRYPOINT ["/usr/local/bin/netprobe"]
CMD ["run", "--config", "/etc/netprobe/netprobe.yaml", "--listen", "0.0.0.0:9108"]
