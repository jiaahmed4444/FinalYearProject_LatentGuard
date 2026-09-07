# LatentGuard Docker Setup Guide

This document explains how to build and run LatentGuard using Docker.

## Quick Start

```bash
# Build all services
docker compose build

# Start the stack
docker compose up -d

# View logs
docker compose logs -f proxy
```

## Docker Architecture

LatentGuard uses a **multi-container architecture** with Docker Compose:

```
┌─────────────────────────────────────────────────────────┐
│                    Docker Compose                        │
├─────────────────────────────────────────────────────────┤
│                                                          │
│  ┌──────────────┐  ┌──────────────┐  ┌─────────────┐  │
│  │   Proxy      │  │     ML       │  │  Dashboard  │  │
│  │  (Go)        │→ │   (Python)   │  │  (Nginx)    │  │
│  │  :8080       │  │   :8000      │  │  :3000      │  │
│  └──────────────┘  └──────────────┘  └─────────────┘  │
│         ↓                 ↓                              │
│  ┌─────────────────────────────────────────────────┐   │
│  │            MongoDB Database                     │   │
│  │            (Audit Log Storage)                  │   │
│  │            :27017                               │   │
│  └─────────────────────────────────────────────────┘   │
│                                                          │
└─────────────────────────────────────────────────────────┘
```

## Individual Service Dockerfiles

Each service has its own Dockerfile:

### 1. **Proxy Service** (`proxy/Dockerfile`)
- **Language**: Go
- **Purpose**: Reverse proxy + Coraza WAF engine
- **Build Context**: `proxy/`
- **Image Name**: `infra-proxy` (in docker-compose)
- **Ports**: 8080 (HTTP), 8443 (TLS)

```dockerfile
FROM golang:1.21-alpine AS builder
# ... builds Go binary
FROM alpine:3.19
# ... runs proxy with Coraza rules mounted
```

### 2. **ML Service** (`ml/Dockerfile`)
- **Language**: Python
- **Purpose**: Autoencoder + HDBSCAN anomaly detection
- **Build Context**: `ml/`
- **Image Name**: `infra-ml`
- **Port**: 8000 (FastAPI)

```dockerfile
FROM python:3.11-slim
# ... installs ML dependencies (PyTorch, scikit-learn, etc.)
# ... runs FastAPI server
```

### 3. **Dashboard** (Nginx)
- **Build**: Uses `nginx:1.26-alpine` + mounts `dashboard/` folder
- **Purpose**: Web UI for operators
- **Port**: 3000 (mapped from container port 80)

### 4. **Database** (MongoDB)
- **Build**: Uses `mongo:6.0` image directly
- **Purpose**: Audit log storage + ML training data
- **Port**: 27017
- **Volume**: `mongo-data` (persistent storage)

## Build Commands

### Build all services
```bash
docker compose build
```

### Build specific service
```bash
docker compose build proxy
docker compose build ml
```

### Build without cache (fresh build)
```bash
docker compose build --no-cache
```

### Build for production
```bash
docker compose -f docker-compose.yml build --no-cache
```

## Run Commands

### Start all services
```bash
docker compose up -d
```

### Start and follow logs
```bash
docker compose up
```

### Stop all services
```bash
docker compose down
```

### Stop and remove volumes (clean slate)
```bash
docker compose down -v
```

### View logs
```bash
# All services
docker compose logs -f

# Specific service
docker compose logs -f proxy
docker compose logs -f ml
docker compose logs -f mongo
```

### Restart a service
```bash
docker compose restart proxy
```

## Environment Variables

Edit `infra/docker-compose.yml` to configure:

```yaml
proxy:
  environment:
    PROXY_LISTEN: ":8080"
    ML_URL: "http://ml:8000"
    MONGO_URI: "mongodb://mongo:27017"
    CORAZA_RULES_DIR: "/etc/coraza/rules"
    TZ: UTC  # Timezone for timestamps

ml:
  environment:
    MONGO_URI: "mongodb://mongo:27017"
    MONGO_DB: "latentguard"
    JWT_SECRET: "dev-only-secret-change-me-for-anything-non-local"
    LLM_PROVIDER: "stub"  # or "gemini", "openai", "anthropic"
    AUTO_RETRAIN_ON_DRIFT: "false"
```

## Volume Mounts

- **`mongo-data`**: MongoDB database persistence
- **`lg-generated-rules`**: AI-generated rules from M9 (shared between proxy & ML)
- **`../dashboard`**: Dashboard HTML (relative to infra/ directory)
- **`../ml/models`**: Trained ML models (persist across restarts)

## Networking

Services communicate over Docker network `latentguard`:
- `proxy` → `ml:8000` (score requests)
- `proxy` → `mongo:27017` (audit logging)
- `ml` → `mongo:27017` (model storage, training data)
- Browser → `proxy:8080` (attack traffic)
- Browser → `dashboard:3000` (operator UI)

## Health Checks

Check service status:
```bash
docker compose ps
```

Test connectivity:
```bash
# Proxy health
curl http://localhost:8080/__healthz

# ML service health
curl http://localhost:8000/healthz

# Dashboard
curl http://localhost:3000

# MongoDB
docker exec latentguard-mongo mongosh --eval "db.adminCommand('ping')"
```

## Production Deployment

For production, consider:

1. **Pin image versions** in docker-compose.yml
2. **Use secrets management** (Docker Secrets or Vault) for JWT_SECRET
3. **Enable restart policies**: `restart: unless-stopped` (already set)
4. **Monitor logs** with Docker logging drivers
5. **Use health checks** in compose file
6. **Scale ML service** with multiple replicas if needed
7. **Set resource limits** (CPU, memory) per service
8. **Use read-only filesystem** where possible
9. **Run as non-root user** (already done for proxy & ml)

## Troubleshooting

### Proxy won't start (rules error)
```bash
docker logs latentguard-proxy
# Check for: "failed to init action severity"
# Fix: Use valid severity values (CRITICAL, ERROR, WARNING, etc.)
```

### ML service connection refused
```bash
docker compose restart ml
docker compose logs ml
# Check MONGO_URI connectivity
```

### Port already in use
```bash
# Kill process on port 8080
lsof -i :8080
kill -9 <PID>

# Or change port in docker-compose.yml:
# ports:
#   - "8888:8080"
```

### Database corruption
```bash
# Rebuild database from scratch
docker compose down -v
docker compose up -d mongo
# Wait for mongo to initialize
```

## Building Custom Images

Extend the multi-stage Dockerfile:

```dockerfile
# Use official LatentGuard image as base
FROM infra-proxy:latest AS custom-proxy

# Add custom rules
COPY custom-rules/ /etc/coraza/rules/custom/

# Rebuild
docker build -t my-latentguard:v1 .
```

## CI/CD Integration

Example GitHub Actions workflow:

```yaml
name: Build Docker Images

on: [push]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: docker/setup-buildx-action@v2
      - uses: docker/build-push-action@v4
        with:
          context: ./proxy
          push: false
          tags: latentguard-proxy:latest
```

## References

- [Docker Compose Documentation](https://docs.docker.com/compose/)
- [Dockerfile Best Practices](https://docs.docker.com/develop/develop-images/dockerfile_best-practices/)
- [Multi-stage Builds](https://docs.docker.com/build/building/multi-stage/)
