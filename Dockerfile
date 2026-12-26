# syntax=docker/dockerfile:1.7

# ---- Frontend: static Next.js export -------------------------------------------
FROM node:24-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---- Backend: Go binaries with embedded UI -------------------------------------
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/out ./internal/webui/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agentscope ./cmd/agentscope \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mock-mcp ./cmd/mock-mcp

# ---- Runtime -------------------------------------------------------------------
FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S agentscope && adduser -S -G agentscope -h /app agentscope
WORKDIR /app
COPY --from=build /out/agentscope /out/mock-mcp ./bin/
COPY config ./config
RUN mkdir -p /data && chown -R agentscope:agentscope /data /app
USER agentscope
ENV AGENTSCOPE_ADDR=0.0.0.0:8080 \
    AGENTSCOPE_LAB_ADDR=127.0.0.1:9090 \
    AGENTSCOPE_DATA_DIR=/data \
    AGENTSCOPE_DEMO_SEED=true \
    AGENTSCOPE_DEMO_RUN_LAB=true \
    AGENTSCOPE_ALLOWED_ORIGINS=http://localhost:8080,http://127.0.0.1:8080 \
    AGENTSCOPE_LOG_LEVEL=info
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/api/v1/health >/dev/null 2>&1 || exit 1
ENTRYPOINT ["./bin/agentscope"]
CMD ["--config", "./config/agentscope.yaml"]
