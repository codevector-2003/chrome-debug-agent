# Governed Chrome Debug Agent
# Built by Agent Manager with the Docker build type (dockerfilePath: Dockerfile).
# Runtime: Go binaries + Node.js (chrome-devtools-mcp) + Debian Chromium.
#
# One image, two programs:
#   agent       the agent (default entrypoint)
#   mcp-bridge  chrome-devtools-mcp over streamable HTTP, for proxy mode
#               (run with --entrypoint /usr/local/bin/mcp-bridge)

FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agent ./cmd/agent \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mcp-bridge ./cmd/mcp-bridge

FROM node:22-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium fonts-liberation fonts-noto-cjk ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Pinned. Puppeteer must not download its own browser; Debian's Chromium is used.
ENV PUPPETEER_SKIP_DOWNLOAD=true
RUN npm install -g chrome-devtools-mcp@1.13.0 && npm cache clean --force

# Chromium managed policy: block file:// and chrome:// URLs and all downloads,
# disable password and card autofill.
COPY policy/chromium-managed.json /etc/chromium/policies/managed/agent.json

COPY --from=build /out/agent /out/mcp-bridge /usr/local/bin/

# Non-root, numeric UID so Kubernetes runAsNonRoot can verify it.
RUN mkdir -p /app/data/evidence && chown -R 10014:10014 /app
WORKDIR /app
USER 10014

# CHROME_EXTRA_ARGS: Chromium's own sandbox needs user namespaces, which
# containers usually lack. Isolation comes from the T2 (gVisor) sandbox tier.
ENV HOME=/tmp \
    PORT=8000 \
    MCP_COMMAND=chrome-devtools-mcp \
    CHROME_PATH=/usr/bin/chromium \
    CHROME_EXTRA_ARGS="--no-sandbox --disable-dev-shm-usage" \
    LEDGER_PATH=/app/data/ledger.jsonl \
    EVIDENCE_DIR=/app/data/evidence

# 8000: agent. 8090: mcp-bridge.
EXPOSE 8000 8090
ENTRYPOINT ["/usr/local/bin/agent"]
