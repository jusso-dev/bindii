# Bindii Helm chart

Deploys Bindii as a reverse proxy in front of your application, and optionally the nftables bouncer as a DaemonSet.

```sh
helm install bindii deploy/helm/bindii \
  --set upstream.url=http://my-app:8080 \
  --set image.tag=<version>
```

Point your Ingress, Gateway or load balancer at the `bindii` Service; Bindii forwards to `upstream.url`.

## Secure defaults

- **Mode:** shadow (observe only). Move to canary and then enforce after reviewing `bindii rollout report` ([operator guide](../../../docs/operator-guide.md)).
- **Pod Security:** pods meet the **restricted** standard, as follows.
  - non-root (UID 65532), read-only root filesystem, `allowPrivilegeEscalation: false`, all capabilities dropped, seccomp `RuntimeDefault`;
  - no service account token mounted, and no service links;
  - the Admin API stays on loopback inside the pod;
  - probes run `bindii healthcheck` in the container.
- **Secrets:** taken from an existing Secret (`existingSecret`), mounted read-only with mode 0400. Nothing secret goes in values. The chart deliberately does not template a Secret, so tokens never pass through Helm values or release history. Bindii generates its own admin token in the state volume on first start.
- **State:** a ReadWriteOnce PVC for decisions and the admin token, with the `Recreate` strategy.

## Values

See `values.yaml` for every option, with comments. The main ones:

| Value | Default | Description |
| --- | --- | --- |
| `upstream.url` | `http://my-app:8080` | The application Bindii protects (required) |
| `mode` | `shadow` | `shadow`, `canary` or `enforce` |
| `config` | `{}` | Extra Bindii configuration merged into `bindii.yaml` (for example `server.trusted_proxies`) |
| `kind` | `Deployment` | Or `DaemonSet` |
| `image.repository`, `image.tag`, `image.digest` | `ghcr.io/jusso-dev/bindii`, appVersion | Prefer a verified digest in production |
| `persistence.enabled` | `true` | PVC for `/var/lib/bindii` |
| `existingSecret` | | Secret mounted at `/etc/bindii/secrets` |
| `maxMemoryMB` | `256` | `state.max_memory_mb`; keep below the memory limit |
| `ingress.enabled` / `httpRoute.enabled` | `false` | Ingress or Gateway API route to the Service |
| `networkPolicy.enabled` | `false` | Restrict ingress to the proxy port and egress to DNS and the upstream (an upstream selector or CIDR is required; add `extraEgress` for feeds and telemetry) |
| `metrics.enabled` | `false` | Metrics port with a bearer token (`metrics.bearerTokenSecretKey` in `existingSecret`) |
| `metrics.serviceMonitor.enabled` | `false` | Prometheus Operator ServiceMonitor |
| `replicaCount` | `1` | See [Several replicas](#several-replicas) |
| `autoscaling.enabled` | `false` | HPA; see [Several replicas](#several-replicas) |
| `proxy.enabled` | `true` | Set `false` to install only the bouncer |
| `adminService.enabled` | `false` | Expose the admin listener (Decision API, for bouncers) in the cluster with TLS from `adminService.tlsSecret` |
| `nftBouncer.enabled` | `false` | nftables bouncer DaemonSet (host network, `NET_ADMIN`) |

## Behind an Ingress controller

Bindii must know which proxies may set `X-Forwarded-For`, or every request appears to come from the ingress controller:

```yaml
config:
  server:
    trusted_proxies: ["10.244.0.0/16"]   # your ingress controller pods
```

## Several replicas

Each pod keeps its own state, so `replicaCount` above 1 and `autoscaling.enabled` need `persistence.enabled=false`. The pods also need one secret in common, with which they sign the pass of a visitor who has solved the challenge, and derive correlation keys and canary buckets. Without it, a visitor who has passed at one pod gets the challenge again from the next. The chart refuses that in `canary` and `enforce` mode:

```sh
kubectl create secret generic bindii-secrets --from-literal=correlation.key="$(openssl rand -hex 32)"
helm upgrade --install bindii deploy/helm/bindii --set upstream.url=http://my-app:8080 \
  --set replicaCount=2 --set persistence.enabled=false \
  --set existingSecret=bindii-secrets \
  --set config.identity.correlation.secret_file=/etc/bindii/secrets/correlation.key
```

The same goes for a `DaemonSet` whose pods serve the same visitors. What the pods do not share: [operator guide](../../../docs/operator-guide.md), More than one Bindii.

## nftables bouncer

The bouncer needs `hostNetwork` and `NET_ADMIN`, so it cannot run under the restricted standard. Install it separately into a namespace labelled `pod-security.kubernetes.io/enforce=privileged`, with `proxy.enabled=false`. It runs as root inside its container, holding only `NET_ADMIN`, with a read-only root filesystem and no privilege escalation. It reaches the Decision API through `adminService` (admin TLS, exposed in the cluster). Steps: [operator guide](../../../docs/operator-guide.md), Kubernetes.

## Checks

CI runs `helm lint --strict` and renders every option. It also checks that the rendered `bindii.yaml` passes `bindii config validate`, and installs the chart into kind under the restricted Pod Security standard.
