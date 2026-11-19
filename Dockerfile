# ============================================================================
# dns-eyes — DNS assurance platform for Infoblox
# ============================================================================

# ---------------------------------------------------------------------------
# Stage 1: build — install Python dependencies into a virtualenv
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

# build-essential / libxmlsec1-dev / pkg-config are needed to compile
# python3-saml's xmlsec bindings, pulled in by py-duo for SAML SSO.  They stay
# in this stage only; the runtime image gets the shared libraries instead.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        git \
        pkg-config \
        libxml2-dev \
        libxmlsec1-dev \
        libxmlsec1-openssl \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build

# Dependency layer (cached unless pyproject.toml OR this RUN changes)
COPY pyproject.toml ./
ARG APP_VERSION=0.0.0
# The trailing import check makes the build FAIL LOUDLY if py-duo did not land
# in the venv, instead of silently shipping an image where SSO is disabled.
RUN mkdir -p dns_eyes \
    && printf '__version__ = "%s"\n' "$APP_VERSION" > dns_eyes/__init__.py \
    && pip install --no-cache-dir ".[server,sso]" \
    && python3 -c "import py_duo; from py_duo.fastapi.router import make_saml_router; print('py-duo OK', getattr(py_duo, '__version__', '?'))"

# ---------------------------------------------------------------------------
# Stage 2: runtime — lean image with source + pre-built deps
# ---------------------------------------------------------------------------
FROM python:3.12-slim

LABEL description="dns-eyes DNS assurance platform for Infoblox" \
      org.opencontainers.image.source="https://github.com/liozzazhang/dns-eyes" \
      org.opencontainers.image.licenses="Apache-2.0"

# libxmlsec1* are the runtime halves of the build-stage -dev packages: without
# them python3-saml fails to import and the app dies at startup rather than at
# build time.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-client \
        sshpass \
        ca-certificates \
        curl \
        libxmlsec1 \
        libxmlsec1-openssl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Run from /app so Path(__file__) resolves templates and static assets.
COPY dns_eyes/          dns_eyes/
COPY config/            config/
COPY pyproject.toml     pyproject.toml
COPY README.md          README.md

RUN mkdir -p /app/data /app/docs/src

# The example config is baked in as the default; mount your own over it:
#   -v /path/to/dns-eyes.yaml:/app/dns-eyes.yaml:ro
COPY dns-eyes.example.yaml /app/dns-eyes.yaml

# Container-specific paths, applied by the config loader as overrides. The
# secret key stays out of the image and is injected via $DNS_EYES_SECRET_KEY.
ENV DNS_EYES_STORE_PATH=data/dns_eyes.db \
    DNS_EYES_BACKUP_DIR=/app/backups

# ssh_profiles.yaml contains credentials — mount it, never bake it in:
#   -v /path/to/ssh_profiles.yaml:/app/config/ssh_profiles.yaml:ro
# Persistent data (SQLite DB, HTML reports):
#   -v dns-eyes-data:/app/data
#   -v dns-eyes-reports:/app/docs/src

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://localhost:8080/health || exit 1

ENTRYPOINT ["python3", "-m", "dns_eyes"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080", "--config", "/app/dns-eyes.yaml"]
