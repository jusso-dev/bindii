# Deployment

| Path | What |
| --- | --- |
| `docker/Dockerfile` | The Bindii image: a static binary on distroless, non-root, no shell. GoReleaser builds the `release` target; `docker build -f deploy/docker/Dockerfile .` builds from source |
| `docker/bouncer-nft.Dockerfile` | The nftables bouncer image: the bouncer plus `nft`, `ipset` and `iptables` with their libraries on an empty base |
| `docker/bindii.yaml` | The configuration baked into the image (shadow mode, admin on loopback) |
| `compose/` | The Docker Compose quickstart ([walkthrough](compose/README.md)) |
| `helm/bindii/` | The Helm chart ([README](helm/bindii/README.md)) |
| `systemd/` | Hardened units for the daemon and the nftables bouncer, installed by the packages |
| `packaging/` | The packages' default configuration and maintainer scripts (nfpm, via GoReleaser) |

How to choose and run each one: [docs/operator-guide.md](../docs/operator-guide.md). Verifying downloads and images: [docs/verify.md](../docs/verify.md).
