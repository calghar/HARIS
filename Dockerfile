# python:3.15.2-slim-trixie. Digest from `docker buildx imagetools inspect python:3.15-slim`.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build

# fastuuid 0.14.0 publishes no cp315 wheel. PyO3 0.26 stops at 3.14, so this stage compiles it with the stable ABI.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl unzip gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

# Release-asset digests: nuclei 3.11.1 (linux amd64/arm64) and nikto 2.6.0.
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG NIKTO_VERSION=2.6.0
ARG NIKTO_SHA256=3057fce7574168e036715ae7ccf2c04fe9a21864514c69fa0644d02de57ca8c8

RUN set -eu; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) nuclei_sha="$NUCLEI_SHA256_AMD64" ;; \
      arm64) nuclei_sha="$NUCLEI_SHA256_ARM64" ;; \
      *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${arch}.zip" -o /tmp/nuclei.zip; \
    printf '%s  %s\n' "$nuclei_sha" /tmp/nuclei.zip | sha256sum -c -; \
    unzip -q -j /tmp/nuclei.zip nuclei -d /usr/local/bin; \
    chmod 755 /usr/local/bin/nuclei; \
    rm /tmp/nuclei.zip; \
    curl -fsSL "https://github.com/sullo/nikto/releases/download/${NIKTO_VERSION}/nikto-main.zip" -o /tmp/nikto.zip; \
    printf '%s  %s\n' "$NIKTO_SHA256" /tmp/nikto.zip | sha256sum -c -; \
    unzip -q /tmp/nikto.zip -d /tmp; \
    mv /tmp/nikto-main /opt/nikto; \
    chmod 755 /opt/nikto/program/nikto.pl; \
    rm /tmp/nikto.zip

# uv 0.9.13, the version that wrote uv.lock. Digest from `docker buildx imagetools inspect`.
COPY --from=ghcr.io/astral-sh/uv:0.9.13@sha256:f07d1bf7b1fb4b983eed2b31320e25a2a76625bdf83d5ff0208fe105d4d8d2f5 /uv /uvx /bin/

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1

# Wapiti and sslyze pin conflicting, known-vulnerable libraries; they live only in the bench stage.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --extra web --extra reporting --extra llm
COPY README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable --extra web --extra reporting --extra llm

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS tools

COPY --from=ghcr.io/astral-sh/uv:0.9.13@sha256:f07d1bf7b1fb4b983eed2b31320e25a2a76625bdf83d5ff0208fe105d4d8d2f5 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON_INSTALL_DIR=/opt/python

COPY docker/tools /tmp/tools
# nassl 5.4.0 has no cp315 wheel or sdist, so these venvs stay on CPython 3.13.
RUN set -eu; \
    UV_PYTHON_DOWNLOADS=automatic uv python install 3.13.9; \
    rm -rf /opt/python/.temp; \
    for tool in wapiti sslyze; do \
      uv venv --python 3.13.9 "/opt/tools/$tool"; \
      uv pip install --python "/opt/tools/$tool/bin/python" --require-hashes -r "/tmp/tools/$tool.txt"; \
    done

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS runtime

# Pinned base still ships zlib, zstd and OpenSSL without the trixie-security fixes.
# Base-image pip vendors vulnerable msgpack, urllib3 and setuptools; the app uses the venv.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl nmap perl \
        libnet-ssleay-perl libio-socket-ssl-perl libjson-perl \
        libxml-writer-perl libxml-libxml-perl \
        zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1 \
        libzstd1=1.5.7+dfsg-1+deb13u1 \
        libssl3t64=3.5.10-1~deb13u1 \
        openssl=3.5.10-1~deb13u1 \
        openssl-provider-legacy=3.5.10-1~deb13u1 \
    && rm -rf /var/lib/apt/lists/* \
        /usr/local/lib/python3.15/site-packages/pip \
        /usr/local/lib/python3.15/site-packages/pip-*.dist-info \
        /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.15 \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin haris

COPY --from=build /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=build /opt/nikto /opt/nikto
RUN ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto

COPY --from=build /app /app
RUN mkdir -p /app/data /app/reports \
    && chown -R haris:haris /app/data /app/reports

WORKDIR /app
ENV PATH="/app/.venv/bin:${PATH}" \
    HOME=/home/haris \
    PYTHONDONTWRITEBYTECODE=1

USER 10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/health || exit 1

CMD ["uvicorn", "--factory", "haris.web.app:create_app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]

FROM runtime AS bench
USER root
COPY --from=tools /opt/python /opt/python
COPY --from=tools /opt/tools /opt/tools
RUN ln -s /opt/tools/wapiti/bin/wapiti /usr/local/bin/wapiti \
    && ln -s /opt/tools/sslyze/bin/sslyze /usr/local/bin/sslyze
USER 10001

# Last stage, so a build without --target yields production.
FROM runtime AS prod
