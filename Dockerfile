FROM node:22-bookworm-slim@sha256:d649c27dae7ba0137b3cef5dd75baa422c08dc3d9e3fc0c23dfb172dc3cc6436 AS account-web-build
# Use the refreshed system store for npm downloads; Node otherwise uses its
# bundled roots even after update-ca-certificates removes a system root.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates \
    && sed -i \
        -e 's@^mozilla/emSign_ECC_Root_CA_-_G3\.crt$@!mozilla/emSign_ECC_Root_CA_-_G3.crt@' \
        -e 's@^mozilla/Comodo_AAA_Services_root\.crt$@!mozilla/Comodo_AAA_Services_root.crt@' \
        /etc/ca-certificates.conf \
    && update-ca-certificates --fresh \
    && rm -rf /var/lib/apt/lists/*
ENV NODE_OPTIONS=--use-openssl-ca
WORKDIR /workspace/Swan/web
COPY Swan/web/package.json Swan/web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY Swan/web/ ./
RUN npm run prepare && npm run check && npm run build

FROM swift:6.1-jammy@sha256:12be34a341945adb64914405ed7b568fcb2d35edbd63a3755007e47dce59456e AS build
# Keep the Swift 6.1/Jammy build baseline explicit and install the same
# system-library development surface SwiftPM uses on a clean Linux builder.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        libsodium-dev pkg-config \
        libsecret-1-dev \
        libglib2.0-dev \
    && sed -i \
        -e 's@^mozilla/emSign_ECC_Root_CA_-_G3\.crt$@!mozilla/emSign_ECC_Root_CA_-_G3.crt@' \
        -e 's@^mozilla/Comodo_AAA_Services_root\.crt$@!mozilla/Comodo_AAA_Services_root.crt@' \
        /etc/ca-certificates.conf \
    && update-ca-certificates --fresh \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
COPY Swan /workspace/Swan
WORKDIR /workspace/Swan
RUN SWAN_LOCAL_INTEGRATION=0 swift build -c release --product swan --disable-automatic-resolution

FROM swift:6.1-jammy-slim@sha256:9550779cb221a096c1a8a865739c41c0e10c4bba9ab14c4ec0b1cf2da6efdbb2 AS runtime
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl libsodium23 libsecret-1-0 \
    && sed -i \
        -e 's@^mozilla/emSign_ECC_Root_CA_-_G3\.crt$@!mozilla/emSign_ECC_Root_CA_-_G3.crt@' \
        -e 's@^mozilla/Comodo_AAA_Services_root\.crt$@!mozilla/Comodo_AAA_Services_root.crt@' \
        /etc/ca-certificates.conf \
    && update-ca-certificates --fresh \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --home-dir /var/lib/swan swan
COPY --from=build /workspace/Swan/.build/release/swan /usr/local/bin/swan
COPY --from=account-web-build /workspace/Swan/web/build /usr/local/share/swan/account
COPY Swan/Profiles /usr/local/share/swan/Profiles
USER swan
WORKDIR /var/lib/swan
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD curl --fail --silent --show-error --max-time 2 http://127.0.0.1:3000/health >/dev/null
ENTRYPOINT ["swan"]

# Laboratory-only stage. `interop/notification-config.json` is disposable lab
# routing — peer pins for `reference-plc`, a `laboratory: true` PLC policy, a
# `did:web:interop-swan-managing-service` audience — and it used to be baked
# into the runtime image with `mkdir`/`touch`/`COPY`, so every production image
# shipped a laboratory PLC configuration one `--notification-config` flag away
# from being loaded. It now lives only here, and the only consumer is the lab's
# `swan-notification-config-init` service, which publishes it into a named
# volume the runtime mounts read-only. A host bind is deliberately not used:
# `Scripts/verify-interop-lab.sh` rejects a bind for that path.
FROM runtime AS interop-notification-config
USER root
COPY Swan/interop/notification-config.json /usr/local/share/swan/interop/notification-config.json
USER swan

# Laboratory-only runtime stage. Adds Python and the five interop/acceptance
# helper scripts needed by lab init services and acceptance runners so they are
# excluded from the default production `runtime` image.
FROM runtime AS interop-runtime
USER root
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*
COPY Swan/interop/bootstrap-local-space.sh /usr/local/bin/swan-interop-bootstrap
COPY Swan/interop/prepare-interop-secrets.sh /usr/local/bin/swan-interop-prepare-secrets
COPY Swan/interop/prepare-caddy-trust.sh /usr/local/bin/swan-interop-caddy-trust
COPY Swan/Scripts/validate-live-interop-artifact.py /usr/local/bin/swan-validate-live-interop-artifact
COPY Swan/Scripts/project-corruption-recovery-witness.py /usr/local/bin/swan-project-corruption-recovery-witness
RUN chmod +x \
    /usr/local/bin/swan-interop-bootstrap \
    /usr/local/bin/swan-interop-prepare-secrets \
    /usr/local/bin/swan-interop-caddy-trust \
    /usr/local/bin/swan-validate-live-interop-artifact \
    /usr/local/bin/swan-project-corruption-recovery-witness
USER swan

# The default (last) stage is the clean runtime. `docker build` with no
# `--target` must never produce an image that carries laboratory configuration
# or scripts, so this trailing stage keeps the lab stages above unreachable by
# accident.
FROM runtime
