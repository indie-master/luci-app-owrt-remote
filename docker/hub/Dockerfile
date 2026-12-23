FROM ubuntu:24.04@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2
ARG HUB_SOURCE_SHA256
ARG HUB_GIT_SHA
LABEL org.opencontainers.image.title="Router Orchestrator HUB" \
      org.router-orchestrator.hub-source-sha256=$HUB_SOURCE_SHA256 \
      org.opencontainers.image.revision=$HUB_GIT_SHA
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PATH=/opt/owrt-venv/bin:$PATH \
    OWRT_REMOTE_STATE_DIR=/var/lib/owrt-remote OWRT_REMOTE_RUNTIME=docker \
    OWRT_REMOTE_RESTART_XRAY_ON_WAN_RECONNECT=0 OWRT_REMOTE_DOCKER_REVISION=$HUB_GIT_SHA
WORKDIR /opt/owrt-remote
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-client openssl ca-certificates procps iproute2 curl python3.12 python3.12-venv libc6 libc-bin login passwd \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssh-client)" ge 1:9.6p1-3ubuntu13.18 \
    && for package in libc6 libc-bin; do dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" ge 2.39-0ubuntu8.13 || exit 1; done \
    && for package in login passwd; do dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" ge 1:4.13+dfsg1-4ubuntu3.4 || exit 1; done \
    && python3.12 -m venv /opt/owrt-venv \
    && rm -rf /var/lib/apt/lists/*
COPY docker/hub/requirements.lock /tmp/requirements.lock
RUN --mount=type=secret,id=pip_ca \
    set -eu; if test -f /run/secrets/pip_ca; then export PIP_CERT=/run/secrets/pip_ca; fi; \
    pip --disable-pip-version-check install --no-cache-dir --only-binary=:all: --no-binary=http-ece -r /tmp/requirements.lock \
    && pip --disable-pip-version-check check \
    && pip --disable-pip-version-check uninstall -y setuptools wheel pip
COPY --chmod=644 vps/owrt-remote-hub.py vps/mobile_api.py vps/hub_release.py vps/hub_extensions.py \
     vps/hub_import.py vps/hub_fleet_migration.py vps/hub_fleet_api.py vps/hub_fleet_driver.py \
     vps/hub_fleet_bootstrap.py vps/log-maintenance.py vps/update-public-key.pem vps/router-models.json ./
COPY deploy/router-orchestrator/versions.json ./product-versions.json
COPY deploy/belt/release-input.json ./release-input.json
COPY vps/static/ ./static/
COPY --chmod=644 docker/hub/belt_runtime.py docker/hub/belt_token_bridge.py docker/hub/belt_release.py docker/hub/belt_fleet_update.py docker/hub/belt_mobile.py ./
COPY --chmod=644 docker/hub/belt_catalogue_activation.py tools/fetch_belt_release.py ./
COPY --chmod=644 scripts/belt-agent/session.sh ./session.sh
COPY --chmod=755 docker/hub/askpass.sh ./bin/askpass.sh
RUN test -n "$HUB_SOURCE_SHA256" && test -n "$HUB_GIT_SHA" && \
    printf '%s  %s\n' "$HUB_SOURCE_SHA256" /opt/owrt-remote/owrt-remote-hub.py | sha256sum -c - && \
    groupadd --gid 23088 rohub && useradd --uid 23088 --gid 23088 --no-create-home \
      --home-dir /opt/owrt-remote --shell /usr/sbin/nologin rohub && \
    chmod -R a+rX /opt/owrt-remote/static && \
    install -d -o 23088 -g 23088 -m 0700 /var/lib/owrt-remote
USER 23088:23088
CMD ["python", "/opt/owrt-remote/owrt-remote-hub.py", "serve"]
