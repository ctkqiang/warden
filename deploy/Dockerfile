# syntax=docker/dockerfile:1
#
# 多阶段构建：编译阶段带完整 Go 工具链，运行阶段只有静态二进制。
# CGO_ENABLED=0 让 SQLite（modernc.org/sqlite）保持纯 Go，镜像可跑在 distroless。
FROM golang:1.23-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags "-s -w -X github.com/ctkqiang/warden/internal/constants.BuildVersion=${VERSION}" \
    -o /out/warden ./cmd/warden

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/warden /usr/local/bin/warden

ENV WARDEN_HOME=/data
VOLUME ["/data"]
EXPOSE 8080

USER nonroot:nonroot

# 非回环监听必须提供 API 令牌（WARDEN_TOKEN），否则 serve 会拒绝启动。
# 这是刻意的 fail-closed 设计：
#   docker run -e WARDEN_TOKEN=change-me -p 127.0.0.1:8080:8080 ...
ENTRYPOINT ["/usr/local/bin/warden"]
CMD ["serve", "--listen", "0.0.0.0:8080"]
