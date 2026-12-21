# syntax=docker/dockerfile:1
#
# Bindii daemon image: a static binary on distroless, non-root (UID 65532),
# no shell or package manager, read-only root filesystem compatible.
#
# Two ways to build:
#   - GoReleaser (releases): the binary is already built for each platform
#     and placed at $TARGETPLATFORM/bindii in the build context. Build with
#     --target release.
#   - From source (local and CI): docker buildx build -f deploy/docker/Dockerfile .
#     builds the binary in the pinned Go image (the default target).
#
# Base images are pinned by digest; refresh them deliberately (see
# docs/operator-guide.md, Upgrades).

# Go 1.27: go.mod requires it (the issue's golang:1.24 predates the
# identity capture APIs Bindii uses).
ARG GO_IMAGE=golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
      -o /out/bindii ./cmd/bindii

# The writable paths the daemon needs, owned by the nonroot user. With a
# read-only root filesystem, mount volumes (or tmpfs) over them.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS dirs
RUN mkdir -p /out/var/lib/bindii /out/var/log/bindii /out/run/bindii /out/etc/bindii \
 && chown -R 65532:65532 /out/var/lib/bindii /out/var/log/bindii /out/run/bindii \
 && chmod 0750 /out/var/lib/bindii /out/var/log/bindii /out/run/bindii

FROM ${RUNTIME_IMAGE} AS base
LABEL org.opencontainers.image.title="bindii" \
      org.opencontainers.image.description="Bindii behavioural L7 firewall and reverse proxy" \
      org.opencontainers.image.source="https://github.com/jusso-dev/bindii" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Bindii"
COPY --from=dirs --chown=65532:65532 /out/ /
COPY deploy/docker/bindii.yaml /etc/bindii/bindii.yaml
USER 65532:65532
ENV BINDII_CONFIG=/etc/bindii/bindii.yaml
EXPOSE 8080 9876
VOLUME ["/var/lib/bindii"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/bin/bindii", "healthcheck"]
ENTRYPOINT ["/usr/bin/bindii"]
CMD ["serve"]

# Release image: the binary GoReleaser built for this platform.
FROM base AS release
ARG TARGETPLATFORM
COPY --chmod=0555 $TARGETPLATFORM/bindii /usr/bin/bindii

# Default: build from source.
FROM base AS source
COPY --from=build --chmod=0555 /out/bindii /usr/bin/bindii
