# Shadow313 NEXUS — canonical Wolfi Python 3.12 production runtime
# The production target is minimal; the nexus target includes the full NEXUS toolchain.
# The final default target aliases nexus so plain `docker build` uses the full runtime.

FROM cgr.dev/chainguard/wolfi-base@sha256:f451ed0bb366a673c00f8c785c525714aee443096c7e2376b7b98aa0b74c88d7 AS builder

# hadolint ignore=DL3018
RUN apk add --no-cache python-3.12 uv ca-certificates-bundle

WORKDIR /build

COPY pyproject.toml README.md ./
COPY shadow313/ ./shadow313/
COPY shadow313_sdk/ ./shadow313_sdk/
COPY shadow313_platform/ ./shadow313_platform/
COPY nexus_toolkit/ ./nexus_toolkit/
COPY MANIFEST.in LICENSE CHANGELOG.md SECURITY.md requirements.txt ./

RUN uv pip install --python /usr/bin/python3.12 --prefix=/install . \
    && uv pip install --python /usr/bin/python3.12 --prefix=/install --upgrade \
        "urllib3==2.8.0" \
        "msgpack==1.2.3" \
    && test -x /install/bin/shadow313 \
    && /usr/bin/python3.12 -c "import sys; print(sys.version)"

FROM cgr.dev/chainguard/wolfi-base@sha256:f451ed0bb366a673c00f8c785c525714aee443096c7e2376b7b98aa0b74c88d7 AS production

SHELL ["/bin/ash", "-o", "pipefail", "-c"]

LABEL org.opencontainers.image.title="Shadow313 NEXUS — Wolfi production runtime"
LABEL org.opencontainers.image.description="Minimal Python 3.12 runtime built from a digest-pinned Wolfi base"
LABEL org.opencontainers.image.version="4.0.0"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.url="https://shadow313.dev"

# hadolint ignore=DL3018
RUN apk add --no-cache python-3.12 bash ca-certificates-bundle \
        openssl-4.0-libcrypto=4.0.4-r0 openssl-4.0-libssl=4.0.4-r0 \
    && apk info -v | grep -Fx 'openssl-4.0-libcrypto-4.0.4-r0' \
    && apk info -v | grep -Fx 'openssl-4.0-libssl-4.0.4-r0'

COPY --from=builder /install /usr/local

ENV PATH="/usr/local/bin:${PATH}"
ENV PYTHONPATH="/usr/local/lib/python3.12/site-packages"
ENV HOME="/home/shadow313"
ENV SHADOW313_AI_BACKEND=ollama
ENV SHADOW313_AI_ENDPOINT=http://host.docker.internal:11434
ENV SHADOW313_AI_MODEL=matarmohamad313/shadow313-nexus:latest

RUN if grep -qE '^[^:]*:[^:]*:1000:' /etc/passwd; then echo "UID 1000 is already allocated" >&2; exit 1; fi \
    && if grep -qE '^[^:]*:[^:]*:1000:' /etc/group; then echo "GID 1000 is already allocated" >&2; exit 1; fi \
    && printf 'shadow313:x:1000:\n' >> /etc/group \
    && printf 'shadow313:x:1000:1000:Shadow313:/home/shadow313:/bin/bash\n' >> /etc/passwd \
    && ln -sf /usr/bin/python3.12 /usr/bin/python \
    && for directory in sessions plugins wordlists logs data reports receipts campaigns agent_runs; do \
        mkdir -p "/home/shadow313/.shadow313/$directory"; \
    done \
    && chown -R 1000:1000 /home/shadow313 \
    && python3.12 -c "import shadow313, yaml, rich, defusedxml; print('Wolfi runtime imports OK')"

USER 1000:1000
WORKDIR /home/shadow313

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD ["python3.12", "-c", "import shadow313; print('ok')"]

EXPOSE 8313
ENTRYPOINT ["shadow313"]
CMD ["--help"]

# ── Full NEXUS dependency layer (Compose-compatible runtime) ─────────────────
FROM builder AS nexus-builder

RUN uv pip install --python /usr/bin/python3.12 --prefix=/install \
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

# Nmap is not currently packaged in the official Wolfi repository.
# Build the upstream release from its source tarball and verify the
# publisher's SHA-256 digest before compiling.
FROM cgr.dev/chainguard/wolfi-base@sha256:f451ed0bb366a673c00f8c785c525714aee443096c7e2376b7b98aa0b74c88d7 AS nmap-builder

# hadolint ignore=DL3018
RUN apk add --no-cache \
        build-base \
        bison \
        bzip2 \
        ca-certificates-bundle \
        coreutils \
        flex \
        linux-headers \
        openssl-4.0-dev \
        wget \
        zlib-dev \
    && wget -q -O /tmp/nmap-7.993.tar.bz2 https://nmap.org/dist/nmap-7.993.tar.bz2 \
    && printf '%s\n' '270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59  /tmp/nmap-7.993.tar.bz2' > /tmp/nmap-7.993.sha256 \
    && sha256sum -c /tmp/nmap-7.993.sha256 \
    && tar -xjf /tmp/nmap-7.993.tar.bz2 -C /tmp

WORKDIR /tmp/nmap-7.993

RUN ./configure \
        --with-libpcap=included \
        --with-liblua=included \
        --with-libpcre=included \
    && make -j2 \
    && make install DESTDIR=/install

# ── Full NEXUS Wolfi runtime (Compose-compatible runtime) ────────────────────
FROM cgr.dev/chainguard/wolfi-base@sha256:f451ed0bb366a673c00f8c785c525714aee443096c7e2376b7b98aa0b74c88d7 AS nexus

SHELL ["/bin/ash", "-o", "pipefail", "-c"]

LABEL org.opencontainers.image.title="Shadow313 NEXUS — Wolfi full NEXUS runtime"
LABEL org.opencontainers.image.description="Wolfi full NEXUS runtime for the Docker Compose stack"
LABEL org.opencontainers.image.version="4.0.0"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.url="https://shadow313.dev"

# hadolint ignore=DL3018
RUN apk add --no-cache \
        python-3.12 \
        bash \
        ca-certificates-bundle \
        tcpdump \
        iproute2 \
        procps \
        net-tools \
        iputils \
        whois \
        openssl-4.0-libcrypto=4.0.4-r0 \
        openssl-4.0-libssl=4.0.4-r0 \
        zlib \
    && apk info -v | grep -Fx 'openssl-4.0-libcrypto-4.0.4-r0' \
    && apk info -v | grep -Fx 'openssl-4.0-libssl-4.0.4-r0'

COPY --from=nexus-builder /install /usr/local
COPY --from=nmap-builder /install/usr/local/ /usr/local/

ENV PATH="/usr/local/bin:${PATH}"
ENV PYTHONPATH="/usr/local/lib/python3.12/site-packages"
ENV HOME="/home/shadow313"
ENV SHADOW313_AI_BACKEND=ollama
ENV SHADOW313_AI_ENDPOINT=http://host.docker.internal:11434
ENV SHADOW313_AI_MODEL=matarmohamad313/shadow313-nexus:latest

RUN if grep -qE '^[^:]*:[^:]*:1000:' /etc/passwd; then echo "UID 1000 is already allocated" >&2; exit 1; fi \
    && if grep -qE '^[^:]*:[^:]*:1000:' /etc/group; then echo "GID 1000 is already allocated" >&2; exit 1; fi \
    && printf 'shadow313:x:1000:\n' >> /etc/group \
    && printf 'shadow313:x:1000:1000:Shadow313:/home/shadow313:/bin/bash\n' >> /etc/passwd \
    && ln -sf /usr/bin/python3.12 /usr/bin/python \
    && for directory in sessions plugins wordlists logs data reports receipts campaigns agent_runs; do \
        mkdir -p "/home/shadow313/.shadow313/$directory"; \
    done \
    && chown -R 1000:1000 /home/shadow313 \
    && for tool in ps ss netstat ip nmap nping ncat tcpdump whois ping; do \
        command -v "$tool" >/dev/null || { echo "Missing required runtime tool: $tool"; exit 1; }; \
    done \
    && python3.12 -c "import shadow313, dns, whois, cryptography, scapy, fastapi, uvicorn, jinja2, networkx, sklearn, joblib, psycopg, alembic; print('Wolfi full NEXUS imports OK')" \
    && python -c "import sys; assert sys.version_info[:2] == (3, 12)" \
    && nmap --version \
    && tcpdump --version

USER 1000:1000
WORKDIR /home/shadow313

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD ["python3.12", "-c", "import shadow313; print('ok')"]

EXPOSE 8313
ENTRYPOINT ["shadow313"]
CMD ["--help"]

# ── Full NEXUS unit-test image (Compose-compatible runtime; never shipped) ──
FROM nexus-builder AS nexus-test-builder

# hadolint ignore=DL3018
RUN apk add --no-cache build-base linux-headers python-3.12-dev

ENV CC=gcc
ENV CXX=g++

RUN uv pip install --python /usr/bin/python3.12 --prefix=/test-install \
    ".[dev]" \
    "scipy" \
    "scapy>=2.5" \
    "dnspython>=2.4" \
    "python-whois>=0.8" \
    "requests" \
    "aiohttp" \
    "pydantic" \
    "fastapi>=0.104" \
    "httpx>=0.27" \
    "uvicorn[standard]>=0.24"

FROM nexus AS nexus-test

USER root
# hadolint ignore=DL3018
RUN apk add --no-cache nodejs-26
COPY --from=nexus-test-builder /test-install /usr/local

ENV SHADOW313_AI_BACKEND=disabled
ENV SHADOW313_VERBOSE=false
ENV PYTHONPATH="/usr/local/lib/python3.12/site-packages"

USER 65532:65532
WORKDIR /workspace

# Plain `docker build` defaults to the full NEXUS runtime, not the test image.
FROM nexus AS default
