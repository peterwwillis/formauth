# syntax=docker/dockerfile:1
#
# Multi-stage so the runtime image carries no compiler, no pip cache and no
# build context: only the installed package and the stdlib.
#
# Build:
#   docker build --build-arg VERSION=0.1.0 -t formauth .
#
# The image runs as root *deliberately* for now: the htpasswd file and the HMAC
# key are 0600 root:root on the host and bind-mounted read-only, and the port is
# published on loopback only. Running unprivileged requires the deployment to
# move those files to 0640 root:formauth first, so it is a coordinated change
# recorded as a pre-1.0 blocker rather than a silent image change.

FROM python:3.15-slim AS build

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /src

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN python -m pip install --no-compile --prefix=/install .


FROM python:3.15-slim AS runtime

ARG VERSION=0.0.0
ARG REVISION=unknown
ARG CREATED=1970-01-01T00:00:00Z
ARG SOURCE=https://github.com/peterwwillis/formauth

LABEL org.opencontainers.image.title="formauth" \
      org.opencontainers.image.description="Single-login authentication gate for Caddy forward_auth, nginx auth_request and Traefik ForwardAuth" \
      org.opencontainers.image.url="${SOURCE}" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}" \
      org.opencontainers.image.licenses="MIT"

# The package defaults to binding 127.0.0.1. Inside a container that is
# unreachable from outside its own network namespace, so the image states the
# wildcard explicitly: containment comes from how the port is published
# (127.0.0.1:19000:8080 in the deployment), never from a listen default.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FORMAUTH_PORT=8080 \
    FORMAUTH_BIND=0.0.0.0

COPY --from=build /install /usr/local

# No installer in the runtime image. Nothing at runtime needs pip, it is the
# largest CVE surface inherited from the base image, and an auth gate should
# not ship a package manager. Dependencies are installed in the build stage.
RUN python -m pip uninstall --yes --quiet pip

EXPOSE 8080

# The probe reads the port and health path from the same configuration the
# server uses (FORMAUTH_CONFIG / FORMAUTH_PORT / FORMAUTH_HEALTH_PATH), so a
# deployment that moves the health path does not end up with a container that
# is running fine but permanently "unhealthy".
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python3", "-m", "formauth", "--healthcheck"]

ENTRYPOINT ["python3", "-u", "-m", "formauth"]
