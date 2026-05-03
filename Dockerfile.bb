# Self-contained multi-stage build for bb-listmonk-fork.
#
# Upstream's `Dockerfile` requires the listmonk binary to be pre-built on the
# host (Make, Go, and Node + Yarn must be installed). This Dockerfile builds
# everything inside Docker so any laptop with Docker can produce a release
# image. Used by `binarybeachio/infrastructure/listmonk/`.
#
# Build:
#   docker build -f Dockerfile.bb \
#     -t git.binarybeach.io/binarybeach/bb-listmonk-fork:v6.1.0-mine.1 \
#     -t git.binarybeach.io/binarybeach/bb-listmonk-fork:latest .
#
# The runtime stage matches upstream's Dockerfile in shape (alpine + tzdata +
# su-exec + docker-entrypoint.sh) so Coolify's healthcheck behavior and
# container UX are identical.

# ---------- Stage 1: frontend (Vue + Vite via Yarn) -------------------------
# Listmonk's email-builder is a sub-package that produces assets the main
# frontend needs at build time. Build email-builder first, copy its dist into
# frontend/public/static/email-builder, then build the main frontend.
#
# Note: the main frontend's yarn install postinstall script copies
# `node_modules/altcha/dist/altcha.umd.cjs` to `../static/public/static/...`,
# so the parent `static/` tree must exist before `yarn install` runs. We
# COPY the full source tree before yarn install for that reason; layer caching
# is sacrificed for correctness.
FROM node:20-bookworm AS frontend
WORKDIR /listmonk
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
 && rm -rf /var/lib/apt/lists/*

# Full source tree first (postinstall scripts reach outside frontend/).
COPY . .

# email-builder first (produces static assets the main frontend embeds)
RUN cd frontend/email-builder && yarn install --frozen-lockfile --network-timeout 600000 \
 && yarn build

# main frontend — depends on email-builder's dist being present
RUN mkdir -p frontend/public/static/email-builder \
 && cp -r frontend/email-builder/dist/* frontend/public/static/email-builder/
RUN cd frontend && yarn install --frozen-lockfile --network-timeout 600000 \
 && yarn build

# ---------- Stage 2: backend (Go + stuffbin) --------------------------------
FROM golang:1.26-bookworm AS backend
WORKDIR /listmonk
RUN apt-get update && apt-get install -y --no-install-recommends git make \
 && rm -rf /var/lib/apt/lists/*

# Cache Go module downloads.
COPY go.mod go.sum ./
RUN go mod download
RUN go install github.com/knadh/stuffbin/...@latest

# Copy the rest of the source. Frontend dist is brought in from stage 1.
COPY . .
COPY --from=frontend /listmonk/frontend/dist ./frontend/dist

# Build the binary, then stuff static assets into it (replicates `make dist`).
ENV CGO_ENABLED=0
RUN make build
RUN /go/bin/stuffbin -a stuff -in listmonk -out listmonk \
        config.toml.sample \
        schema.sql queries:/queries permissions.json \
        static/public:/public \
        static/email-templates \
        frontend/dist:/admin \
        i18n:/i18n

# ---------- Stage 3: runtime ------------------------------------------------
# Mirrors upstream's Dockerfile: alpine, tzdata, su-exec, the entrypoint
# script, and the binary on PATH.
FROM alpine:latest
RUN apk --no-cache add ca-certificates tzdata shadow su-exec wget
WORKDIR /listmonk
COPY --from=backend /listmonk/listmonk .
COPY --from=backend /listmonk/config.toml.sample config.toml
COPY --from=backend /listmonk/docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh
EXPOSE 9000
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["./listmonk"]
