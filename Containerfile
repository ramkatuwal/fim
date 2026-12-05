# Application build image. The build context is restricted by
# Containerfile.dockerignore; test sources and evidence use separate contexts.
FROM node:24.22.3-trixie-slim@sha256:60587baa7c895cf438d44f691e4ac8248b36c13b26be77332f874bebb3a64201 AS runtime-base
ARG DEBIAN_SNAPSHOT=20261122T000000Z
ARG SOURCE_DATE_EPOCH=0
RUN set -eu; \
    printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/99snapshot; \
    printf 'Types: deb\nURIs: http://snapshot.debian.org/archive/debian/%s/\nSuites: trixie trixie-updates\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\n\nTypes: deb\nURIs: http://snapshot.debian.org/archive/debian-security/%s/\nSuites: trixie-security\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\n' \
      "$DEBIAN_SNAPSHOT" "$DEBIAN_SNAPSHOT" > /etc/apt/sources.list.d/debian.sources; \
    apt-get -o Acquire::Check-Valid-Until=false update; \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb /var/log/apt/*; \
    rm -f /var/log/dpkg.log /var/cache/ldconfig/aux-cache

FROM runtime-base AS pnpm-base
ENV COREPACK_HOME=/opt/corepack
RUN corepack enable && corepack prepare pnpm@12.16.1 --activate && pnpm --version && rm -rf /tmp/node-compile-cache

# Development/toolchain dependencies exist only in this build stage.
FROM pnpm-base AS build
ARG SOURCE_DATE_EPOCH=0
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY apps/worker/package.json apps/worker/package.json
COPY packages/contracts/package.json packages/contracts/package.json
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

# Runtime dependency closure excludes root and workspace devDependencies and
# limits workspace installation to API, worker, and their contract dependency.
# Third-party package metadata (.github directories) are explicitly excluded
# from the production image to avoid shipping unnecessary CI/CD metadata.
FROM pnpm-base AS prod-deps
ARG SOURCE_DATE_EPOCH=0
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY apps/worker/package.json apps/worker/package.json
COPY packages/contracts/package.json packages/contracts/package.json
RUN pnpm install --prod --frozen-lockfile \
    --filter @fibermap/api --filter @fibermap/worker --filter @fibermap/contracts
# Remove third-party package metadata (.github directories) that are not
# required at runtime. This prevents CI/CD metadata from entering the
# production OCI layer history while preserving package functionality,
# licenses, and security metadata (README, LICENSE, etc.).
RUN find /app/node_modules -type d -name ".github" -exec rm -rf {} + 2>/dev/null || true
COPY scripts/release/prepare-runtime-manifests.mjs scripts/release/prepare-runtime-manifests.mjs
RUN node scripts/release/prepare-runtime-manifests.mjs --root /app
COPY scripts/release/generate-sbom.mjs scripts/release/generate-sbom.mjs
COPY scripts/release/normalize-pnpm-runtime-metadata.mjs scripts/release/normalize-pnpm-runtime-metadata.mjs
RUN mkdir -p /candidate-sbom && node scripts/release/generate-sbom.mjs \
    --root /app --modules /app/node_modules --scope runtime \
    --output /candidate-sbom/runtime-dependencies.cdx.json
RUN node scripts/release/normalize-pnpm-runtime-metadata.mjs --root /app

# Source dependency SBOM is emitted as a test-build target, not runtime payload.
FROM build AS source-sbom
ARG FIM_SOURCE_MANIFEST_SHA256
RUN mkdir -p /candidate-sbom && node scripts/release/generate-sbom.mjs \
    --root /app --modules /app/node_modules --scope source \
    --source-manifest-sha256 "$FIM_SOURCE_MANIFEST_SHA256" \
    --output /candidate-sbom/source-dependencies.cdx.json

# Remove toolchains from the final filesystem before it is flattened into the
# allowlist-only runtime image. Deleting from an inherited image layer would
# leave the package-manager bytes recoverable from the OCI archive.
FROM runtime-base AS runtime-base-pruned
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-v1.22.22 \
    && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
      /usr/local/bin/yarn /usr/local/bin/yarnpkg

# Assemble a package-inventoried OS closure for the application runtime. The
# build stages retain the full Debian toolchain; the final image carries only
# Node's verified shared-library closure, POSIX shell, Debian package metadata
# for those packages, and explicit runtime assets. This avoids shipping unused
# package managers, mount/admin tools, Perl, SQLite, systemd libraries and other
# OS utilities while preserving a shell for the migrator and entrypoint.
FROM runtime-base-pruned AS runtime-rootfs
COPY scripts/release/create-runtime-rootfs.mjs /tmp/create-runtime-rootfs.mjs
RUN node /tmp/create-runtime-rootfs.mjs --source-root / --output-root /runtime-rootfs

# Export dependency and OS-closure inventories for review. They are excluded
# from the application runtime payload and are not signed/trusted release BOMs.
FROM scratch AS candidate-sbom-output
COPY --from=source-sbom /candidate-sbom/source-dependencies.cdx.json /source-dependencies.cdx.json
COPY --from=prod-deps /candidate-sbom/runtime-dependencies.cdx.json /runtime-dependencies.cdx.json
COPY --from=runtime-rootfs /runtime-rootfs/usr/share/fibermap/runtime-os-inventory.json /runtime-os-inventory.json

# The runtime root contains the curated Debian/Node filesystem, with no hidden
# build or package-manager layers. Application dependency closure remains
# installed separately from the full-build context.
FROM scratch AS runtime
COPY --from=runtime-rootfs /runtime-rootfs/ /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV NODE_VERSION=24.22.3
ENV NODE_ENV=production
ENV TZ=UTC
WORKDIR /app
COPY --from=prod-deps /app/node_modules ./node_modules
COPY --from=prod-deps /app/apps/api/node_modules ./apps/api/node_modules
COPY --from=prod-deps /app/apps/worker/node_modules ./apps/worker/node_modules

COPY --from=prod-deps /app/package.json ./package.json
COPY --from=prod-deps /app/apps/api/package.json ./apps/api/package.json
COPY --from=prod-deps /app/apps/worker/package.json ./apps/worker/package.json
COPY --from=prod-deps /app/packages/contracts/package.json ./packages/contracts/package.json

COPY --from=build /app/apps/api/dist ./apps/api/dist
COPY --from=build /app/apps/web/dist ./apps/web/dist
COPY --from=build /app/apps/worker/dist ./apps/worker/dist
COPY --from=build /app/packages/contracts/dist ./packages/contracts/dist
COPY --from=build /app/db/migrations ./db/migrations
COPY --from=build /app/scripts/migrate.sh ./scripts/migrate.sh

USER node
EXPOSE 3000
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["node", "apps/api/dist/main.js"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3000/health/live').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
