# 多阶段构建：Go 静态编译 + 最小运行镜像
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '-s -w' -o /out/scmax-relay .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /out/scmax-relay /usr/local/bin/scmax-relay
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENV SCMAX_CONFIG=/data/config.json
VOLUME ["/data"]
EXPOSE 18787
ENTRYPOINT ["/entrypoint.sh"]
