# syntax=docker/dockerfile:1
#
# nftables bouncer image. The bouncer runs nft (or ipset and iptables, on
# hosts without nftables) to manage its own table, so the image carries
# those tools: the binaries, their shared libraries (glibc included), the
# CA bundle (for an https Decision API) and the xtables extensions, copied from a patched, digest-pinned Debian onto
# an empty image. There is no shell and no package manager; nothing else
# from Debian is included. The dpkg status entries for the copied packages
# are kept so image scanners can match them against advisories.
#
# Privileges: the bouncer needs CAP_NET_ADMIN in the host network
# namespace, and nothing else. It runs as UID 0 *inside* the container with
# every other capability dropped. A non-root user cannot hold
# CAP_NET_ADMIN here: Docker and Kubernetes grant no ambient capabilities,
# and the kernel ignores file capabilities under no_new_privs, which the
# hardened settings below require. Root holding only CAP_NET_ADMIN, with no
# new privileges and a read-only root filesystem, is the narrower grant.
# Because CAP_DAC_OVERRIDE is dropped, root inside the container can only
# read files it owns: mount the API key as a root-owned 0400 secret.
#
#   docker run --network host --cap-drop ALL --cap-add NET_ADMIN \
#     --security-opt no-new-privileges:true --read-only \
#     -v bouncer-state:/var/lib/bindii-bouncer-nft \
#     -v /etc/bindii/nft.key:/run/secrets/nft.key:ro \
#     -e BINDII_API_URL=http://127.0.0.1:9876 \
#     -e BINDII_API_KEY_FILE=/run/secrets/nft.key \
#     ghcr.io/jusso-dev/bindii-bouncer-nft
#
# The ipset backend on legacy iptables may also need CAP_NET_RAW; the
# nftables backend does not.

# Go 1.27: go.mod requires it (the issue's golang:1.24 predates the
# identity capture APIs Bindii uses).
ARG GO_IMAGE=golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
ARG DEBIAN_IMAGE=debian:12-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/bindii-bouncer-nft ./cmd/bindii-bouncer-nft

# Collect the firewall tools and exactly the libraries they load into
# /out, preserving paths. Runs for the target platform.
FROM ${DEBIAN_IMAGE} AS tools
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables ipset iptables ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# Everything the tools load goes to /lib/<triplet> and the loader to its
# standard path; ldd lists glibc and the loader too.
RUN set -eu; \
    triplet=$(basename "$(dirname "$(ldd /usr/sbin/nft | awk '/libc.so/ {print $3}')")"); \
    libdir=/out/lib/$triplet; \
    mkdir -p /out/usr/sbin /out/var/lib/bindii-bouncer-nft /out/etc "$libdir"; \
    cp -a /usr/sbin/nft /usr/sbin/ipset /usr/sbin/xtables-nft-multi /out/usr/sbin/; \
    for n in iptables ip6tables iptables-restore ip6tables-restore iptables-save ip6tables-save; do \
      ln -s xtables-nft-multi /out/usr/sbin/$n; \
    done; \
    xt=/usr/lib/$triplet/xtables; \
    mkdir -p "/out/usr/lib/$triplet" && cp -a "$xt" "/out/usr/lib/$triplet/"; \
    for lib in $(ldd /usr/sbin/nft /usr/sbin/ipset /usr/sbin/xtables-nft-multi "$xt"/*.so | awk '/=> \// {print $3}' | sort -u); do \
      cp -L "$lib" "$libdir/$(basename "$lib")"; \
    done; \
    loader=$(ldd /usr/sbin/nft | awk '/ld-linux/ {print $1}'); \
    mkdir -p "/out$(dirname "$loader")" && cp -L "$loader" "/out$loader"; \
    mkdir -p /out/var/lib/dpkg/status.d; \
    for f in /usr/sbin/nft /usr/sbin/ipset /usr/sbin/xtables-nft-multi $(ldd /usr/sbin/nft /usr/sbin/ipset /usr/sbin/xtables-nft-multi "$xt"/*.so | awk '/=> \// {print $3}'); do \
      real=$(readlink -f "$f"); \
      dpkg -S "$real" 2>/dev/null || dpkg -S "$(echo "$real" | sed 's|^/usr/lib/|/lib/|')" 2>/dev/null || { echo "no package owns $real" >&2; exit 1; }; \
    done | cut -d: -f1 | sort -u | while read -r pkg; do \
      name=${pkg%%:*}; \
      dpkg-query -s "$pkg" > "/out/var/lib/dpkg/status.d/$name"; \
      [ -f "/var/lib/dpkg/info/$pkg.md5sums" ] && cp "/var/lib/dpkg/info/$pkg.md5sums" "/out/var/lib/dpkg/status.d/$name.md5sums" || true; \
    done; \
    mkdir -p /out/usr/lib /out/etc/dpkg/origins; \
    cp /usr/lib/os-release /out/usr/lib/os-release; \
    ln -s ../usr/lib/os-release /out/etc/os-release; \
    cp /etc/dpkg/origins/debian /out/etc/dpkg/origins/debian; \
    cp /etc/debian_version /out/etc/debian_version; \
    printf 'root:x:0:0:root:/root:/sbin/nologin\n' > /out/etc/passwd; \
    printf 'root:x:0:\n' > /out/etc/group; \
    cp -a /etc/ethertypes /out/etc/ 2>/dev/null || true; \
    mkdir -p /out/etc/ssl/certs && cp /etc/ssl/certs/ca-certificates.crt /out/etc/ssl/certs/; \
    dpkg-query -s ca-certificates > /out/var/lib/dpkg/status.d/ca-certificates; \
    chmod 0700 /out/var/lib/bindii-bouncer-nft

FROM scratch AS base
LABEL org.opencontainers.image.title="bindii-bouncer-nft" \
      org.opencontainers.image.description="Bindii nftables bouncer: enforces ip and cidr block decisions in the kernel firewall" \
      org.opencontainers.image.source="https://github.com/jusso-dev/bindii" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Bindii"
COPY --from=tools /out/ /
# iptables takes a lock file; keep it in the state volume so the root
# filesystem can be read-only.
ENV XTABLES_LOCKFILE=/var/lib/bindii-bouncer-nft/xtables.lock
USER 0:0
VOLUME ["/var/lib/bindii-bouncer-nft"]
ENTRYPOINT ["/usr/bin/bindii-bouncer-nft"]

FROM base AS release
ARG TARGETPLATFORM
COPY --chmod=0555 $TARGETPLATFORM/bindii-bouncer-nft /usr/bin/bindii-bouncer-nft

FROM base AS source
COPY --from=build --chmod=0555 /out/bindii-bouncer-nft /usr/bin/bindii-bouncer-nft
