FROM golang:1.26-alpine AS builder

WORKDIR /app

COPY go.mod ./

RUN go mod download && go mod tidy

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /wdtt-server .

FROM alpine:latest

RUN apk --no-cache add ca-certificates iptables wireguard-tools iproute2

WORKDIR /app

COPY --from=builder /wdtt-server /usr/local/bin/wdtt-server

VOLUME /data

EXPOSE 56000/udp
EXPOSE 56001/udp
EXPOSE 56003/tcp
EXPOSE 56003/udp

ENV MAIN_PASSWORD=""
ENV CONFIG_DIR=/data
ENV LISTEN_ADDR=0.0.0.0:56000
ENV LISTEN_RAW_ADDR=0.0.0.0:56003
ENV ADMIN_TG_ID=""
ENV BOT_TOKEN=""

# Запуск сервера
CMD wdtt-server -config-dir ${CONFIG_DIR} -password ${MAIN_PASSWORD} -listen ${LISTEN_ADDR} -listen-raw ${LISTEN_RAW_ADDR} -admin ${ADMIN_TG_ID} -bot-token ${BOT_TOKEN}