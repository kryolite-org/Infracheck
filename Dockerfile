FROM golang:1.24-alpine AS builder

RUN apk add --no-cache git ca-certificates

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=0.1.0
ARG BUILD_DATE

RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-w -s -X main.version=${VERSION} -X main.buildDate=${BUILD_DATE}" \
    -o /usr/local/bin/infracheck .

FROM alpine:3.20 AS scan

RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /usr/local/bin/infracheck /usr/local/bin/infracheck

ENTRYPOINT ["infracheck"]

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /usr/local/bin/infracheck /infracheck

ENTRYPOINT ["/infracheck"]
