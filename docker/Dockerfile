# Stage 1: Build React static assets
FROM node:22-alpine AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Build Go backend
FROM golang:alpine AS go-builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY migrations/ ./migrations/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /agenttrust ./cmd/agenttrust

# Stage 3: Minimal non-root runtime
FROM alpine:3.21
RUN addgroup -S agenttrust && adduser -S -G agenttrust agenttrust
WORKDIR /app
COPY --from=go-builder /agenttrust /app/agenttrust
COPY --from=frontend-builder /app/frontend/dist /app/frontend/dist
COPY open-agentic/ /app/open-agentic/
COPY tests/fixtures/ /app/tests/fixtures/
RUN mkdir -p /data && chown -R agenttrust:agenttrust /data /app

USER agenttrust
EXPOSE 8787
ENV AGENTTRUST_DATA_DIR=/data
ENV AGENTTRUST_FRONTEND_DIST_DIR=/app/frontend/dist
ENV AGENTTRUST_OPEN_AGENTIC_DIR=/app/open-agentic

ENTRYPOINT ["/app/agenttrust"]
