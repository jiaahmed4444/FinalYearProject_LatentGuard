# LatentGuard - Adaptive Dual-Layer WAF
# Multi-stage build for complete FYP application
# Build: docker build -t latentguard:latest .
# Run: docker compose up

FROM ubuntu:22.04 AS base
RUN apt-get update && apt-get install -y \
    curl wget git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ============================================================================
# Stage 1: Build Go Proxy
# ============================================================================
FROM golang:1.21-alpine AS proxy-builder
WORKDIR /src
COPY proxy/go.mod proxy/go.sum ./
RUN go mod download
COPY proxy .
RUN CGO_ENABLED=0 go build -o /out/proxy ./cmd/proxy

# ============================================================================
# Stage 2: Python ML Service Builder
# ============================================================================
FROM python:3.11-slim AS ml-builder
WORKDIR /tmp
COPY ml/requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# ============================================================================
# Stage 3: Final Proxy Image
# ============================================================================
FROM alpine:3.19 AS proxy
RUN adduser -D -u 1000 latentguard
COPY --from=proxy-builder /out/proxy /usr/local/bin/proxy
COPY proxy/rules /etc/coraza/rules
USER latentguard
EXPOSE 8080 8443
ENTRYPOINT ["/usr/local/bin/proxy"]

# ============================================================================
# Stage 4: Final ML Service Image
# ============================================================================
FROM python:3.11-slim AS ml
WORKDIR /app
COPY ml/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ml ./
COPY datasets /app/datasets
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# ============================================================================
# Stage 5: Dashboard (Nginx)
# ============================================================================
FROM nginx:1.26-alpine AS dashboard
COPY dashboard /usr/share/nginx/html
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]

# ============================================================================
# Stage 6: MongoDB
# ============================================================================
FROM mongo:6.0 AS database
EXPOSE 27017
