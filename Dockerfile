# Governed Chrome Debug Agent
# Built by Agent Manager with the Docker build type (dockerfilePath: Dockerfile).
# Runtime: Go binaries + Node.js (chrome-devtools-mcp) + Debian Chromium.
#
# One image, several programs:
#   agent             the agent (default entrypoint)
#   mcp-bridge        chrome-devtools-mcp over streamable HTTP, for proxy mode
#   egress-proxy      the forward proxy Chrome's traffic goes through
#   ledger-verify     checks the ledger (file or Postgres)
#   ledger-retention  removes ledger sessions past retention (Postgres)
# Run the others with --entrypoint /usr/local/bin/<name>.

FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN for c in agent mcp-bridge egress-proxy ledger-verify ledger-retention; do \
      CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/$c ./cmd/$c || exit 1; \
    done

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

COPY --from=build /out/ /usr/local/bin/
COPY migrations /app/migrations

# Non-root, numeric UID so Kubernetes runAsNonRoot can verify it.
# Agent Manager runs the container with a read-only root filesystem and a
# writable volume at /data; elsewhere /data is a plain directory.
RUN mkdir -p /data/evidence && chown -R 10014:10014 /app /data
WORKDIR /app
USER 10014

# CHROME_EXTRA_ARGS: Chromium's own sandbox needs user namespaces, which
# containers usually lack. Isolation comes from the T2 (gVisor) sandbox tier.
ENV HOME=/tmp \
    PORT=8000 \
    MCP_COMMAND=chrome-devtools-mcp \
    CHROME_PATH=/usr/bin/chromium \
    CHROME_EXTRA_ARGS="--no-sandbox --disable-dev-shm-usage" \
    LEDGER_PATH=/data/ledger.jsonl \
    EVIDENCE_DIR=/data/evidence

# 8000: agent. 8090: mcp-bridge. 3128+: egress proxy slots, 3199: its admin API.
EXPOSE 8000 8090 3128 3199
ENTRYPOINT ["/usr/local/bin/agent"]
