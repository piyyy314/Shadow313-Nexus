# ═══════════════════════════════════════════════════════════════
# Shadow313 NEXUS v4.0.0 — Dockerfile
# Multi-stage build: slim production + full NEXUS image
# ═══════════════════════════════════════════════════════════════
#
# FIX NOTES (Dockerfile:42 / network failure):
#   - Removed `COPY data/ ...` — data/ dir doesn't exist in repo
#   - Consolidated redundant RUN chown calls into one
#   - Added --no-install-recommends everywhere for smaller layers
#   - Added ARG HTTP_PROXY / HTTPS_PROXY for corporate/WSL2 builds
#   - Added apt-get retry logic for flaky network environments
#   - Debian Trixie packages are resolved from current repositories at build time
#   - Full NEXUS runtime excludes mismatched development headers and verifies required tools
#

# ── Build-time proxy args (pass with --build-arg if behind proxy) ──
ARG HTTP_PROXY=""
ARG HTTPS_PROXY=""
ARG NO_PROXY="localhost,127.0.0.1"

# ── Stage 1: Builder ──────────────────────────────────────────────
FROM python:3.12-slim-trixie AS builder

ARG HTTP_PROXY
ARG HTTPS_PROXY
ENV http_proxy=${HTTP_PROXY} https_proxy=${HTTPS_PROXY}

WORKDIR /build

# Install build deps with retry on network failure
# hadolint ignore=DL3008
RUN apt-get update -o Acquire::Retries=3 \
    && apt-get install -y --no-install-recommends \
        gcc g++ \
        libssl-dev libffi-dev git \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY shadow313/ ./shadow313/
COPY shadow313_sdk/ ./shadow313_sdk/
COPY shadow313_platform/ ./shadow313_platform/
COPY nexus_toolkit/ ./nexus_toolkit/
COPY MANIFEST.in LICENSE CHANGELOG.md SECURITY.md requirements.txt ./

RUN pip install --no-cache-dir --upgrade pip==26.2.2 wheel==0.48.0 \
    && pip install --no-cache-dir --prefix=/install . \
    && pip install --no-cache-dir --prefix=/install --upgrade \
        "urllib3==2.8.0" \
        "msgpack==1.2.3"


# ── Stage 2: Production (slim) ────────────────────────────────────
FROM python:3.12-slim-trixie AS production-base

ARG HTTP_PROXY
ARG HTTPS_PROXY
ENV http_proxy=${HTTP_PROXY} https_proxy=${HTTPS_PROXY}

LABEL org.opencontainers.image.title="Shadow313 NEXUS"
LABEL org.opencontainers.image.description="Local-First AI-Powered Security Intelligence CLI"
LABEL org.opencontainers.image.version="4.0.0"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.url="https://shadow313.dev"

# Install runtime deps with retry
# hadolint ignore=DL3008
RUN apt-get update -o Acquire::Retries=3 \
    && apt-get install -y --no-install-recommends \
        libssl3t64 \
    && rm -rf /var/lib/apt/lists/*

# Apply the latest Debian security fixes to base-image packages
RUN apt-get update -o Acquire::Retries=3 && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*

# Clear proxy env after apt (don't leak into runtime)
ENV http_proxy="" https_proxy=""

COPY --from=builder /install /usr/local

# Keep pip in this shared base because the derived NEXUS stage installs optional dependencies.
# Final image targets remove pip, setuptools, and wheel after package installation is complete.

# Create user + all required dirs in ONE RUN layer (was split across 3)
RUN useradd -m -s /bin/bash shadow313 \
    && for directory in sessions plugins wordlists logs data reports receipts campaigns agent_runs; do \
        mkdir -p "/home/shadow313/.shadow313/$directory"; \
       done \
    && chown -R shadow313:shadow313 /home/shadow313/.shadow313

USER shadow313
WORKDIR /home/shadow313

ENV SHADOW313_AI_BACKEND=ollama
ENV SHADOW313_AI_ENDPOINT=http://host.docker.internal:11434
ENV SHADOW313_AI_MODEL=mistral:7b

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import shadow313; print('ok')"]

EXPOSE 8313

ENTRYPOINT ["shadow313"]
CMD ["--help"]


# ── Stage 3: Slim production runtime ──────────────────────────────
FROM production-base AS production

USER root
RUN python -m pip check \
    && python -m pip uninstall -y pip setuptools wheel
USER shadow313


# ── Stage 4: Full NEXUS (all optional deps) ───────────────────────
FROM production-base AS nexus

ARG HTTP_PROXY
ARG HTTPS_PROXY
ENV http_proxy=${HTTP_PROXY} https_proxy=${HTTPS_PROXY}

USER root

# Intentionally unpinned: resolve the latest Trixie security repository versions.
# hadolint ignore=DL3008
RUN apt-get update -o Acquire::Retries=3 \
    && apt-get install -y --no-install-recommends \
        whois nmap tcpdump ldnsutils iputils-ping procps iproute2 net-tools \
    && apt-get upgrade -y --no-install-recommends \
    && for tool in ps ss netstat ip nmap tcpdump whois ping drill; do command -v "$tool" >/dev/null || { echo "Missing required runtime tool: $tool"; exit 1; }; done \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    "dnspython>=2.4" \
    "python-whois>=0.8" \
    "cryptography>=41.0" \
    "scapy>=2.5" \
    "fastapi>=0.104" \
    "uvicorn[standard]>=0.24" \
    "jinja2>=3.1" \
    "networkx>=3.2" \
    "scikit-learn>=1.3" \
    "joblib>=1.3" \
    "psycopg[binary]>=3.1" \
    "alembic>=1.13"

RUN python -m pip check \
    && python -m pip uninstall -y pip setuptools wheel

ENV http_proxy="" https_proxy=""
USER shadow313
