# Signed threat intelligence and scenario feeds

Feeds keep Bindii current with new attacker infrastructure and new agentic attack patterns without a release. Feed updates are also an attack surface: a compromised or poisoned feed could block legitimate users or disable detections. So every bundle is signed, every file is hashed, content is validated before anything is activated, new versions can be staged in shadow first, and a bad version rolls back automatically.

## Subscribing

```yaml
feeds:
  enabled: true                  # off by default; polling reveals your IP to the feed host
  poll_interval: 15m
  jitter: 0.2
  sources:
    - name: bindii-community
      url: "https://feeds.example.org/bindii/index.json"
      trusted_keys:
        - "ed25519:BASE64PUBLICKEY"
      subscribe: [ipv4, ipv6, asns, ja4, scenarios]   # empty means everything
    - name: local-offline
      path: "/var/lib/bindii/feeds/incoming"
      trusted_keys: ["ed25519:BASE64PUBLICKEY"]
  max_bundle_mb: 50
  max_entries: 1000000
  activation: staged             # staged | immediate
  staging_period: 1h
  allow_scenario_actions_above: tarpit
  indicator_action: block        # IP and CIDR indicators
  asn_action: challenge          # ASN indicators (whole networks)
  ja4_weight: 15                 # score added for a JA4 or correlation indicator
  expired_grace: 0s              # 0 keeps enforcing an expired feed, with warnings
  revoked_keys: []               # 16 character key IDs no longer trusted
```

`bindii feeds list` shows each source's version, phase, previous versions, last check and last error.

The URL of a private feed may hold what lets one read it: a user and password (`https://user:password@feeds.example.org/index.json`), an unguessable path or a token in the query. Errors, logs and alerts name only the host. A user and password are sent to that host only, for the index and the bundles.

## What a feed can do

| Content | Effect |
| --- | --- |
| `indicators/ipv4.txt`, `ipv6.txt` | Decisions on the address or CIDR with `origin: feed`, action `indicator_action` (default `block`), valid until the feed expires and refreshed on each update. A line may lower the action (`action=tarpit`) but never raise it |
| `indicators/asns.txt` | Decisions on the ASN, with action `asn_action` (default `challenge`: an ASN is a whole network) |
| `indicators/ja4.txt`, `correlation.txt` | **Score only.** A matching client gets `ja4_weight` added to its behaviour score, capped at half the challenge threshold. An indicator can tip real behaviour over the threshold, but it never decides on its own, because fingerprints are shared by many legitimate clients |
| `scenarios/*.yaml` | Feed scenarios, compiled with the scenario validator. Their action is capped at `allow_scenario_actions_above` (default `tarpit`; `scenarios.max_feed_action` is the same setting, and the stricter counts if both are changed) unless you override a scenario locally |

Safeguards:

- **CIDR breadth:** feeds may not list CIDRs broader than /16 (IPv4) or /48 (IPv6; a /32 is a whole provider allocation), nor unspecified or loopback addresses. Internal networks (`192.168.0.0/16`, link-local or shared address space, for example) are refused as well, since lists of unroutable addresses have them and your own visitors may be there; single internal addresses are fine. A source with `allow_broad_cidrs: true` lifts both limits.
- **Whole-bundle rejection:** one malformed line rejects the whole bundle, rather than loading part of it.
- **Allowlists and rollout still apply:** feed decisions go through the rollout gate like any other decision. Allowlists, shadow mode and canary all apply. Feed decisions are also evicted first when the decision store is full.

## The verification pipeline

For every bundle, from a URL or the offline directory:

1. **Fetch:** downloads use HTTPS only, with a timeout and a size limit (`max_bundle_mb`). Redirects to non-HTTPS URLs are refused. Polling uses `If-None-Match` and `If-Modified-Since`, so an unchanged feed costs one small request. The index's validators are only kept once the version it names is installed, so a failed or rejected download is retried on the next poll rather than hidden behind a "not modified" response. Errors back off exponentially. Only a fixed `User-Agent: bindii-feeds` is sent.
2. **Extract and verify the signature:** `manifest.json` must be the first entry. Its signature is verified against the source's trusted keys, minus `revoked_keys`, before any other file is read. Every following file must be listed in the signed manifest with exactly its declared size, so a bundle cannot make Bindii buffer content the signature does not vouch for. Absolute paths, `..`, symlinks, hard links, devices and FIFOs are refused. The total uncompressed size (10 times `max_bundle_mb`) and the entry count are bounded, which protects against compression bombs.
3. **Deltas:** a delta is applied to the local version and must reproduce its signed `result`. If it does not, or anything else about the delta fails, the full bundle is fetched instead.
4. **Files:** every file's size and SHA-256 must match the manifest. Files not in the manifest, and paths outside the bundle layout, are rejected.
5. **Policy:** checked in this order.
   - The bundle must not have expired. If it seems to have, the error includes the system time so a wrong clock is easy to spot.
   - `created_at` must not be in the future.
   - `min_bindii_version` must be met.
   - The feed name must match the source.
   - The version must be newer than any version seen before. This is downgrade and replay protection, and a rollback does not lower the bar.
   - The version must not be one that was rolled back.
6. **Content:** every indicator is parsed under the CIDR policy, every scenario compiles, and `max_entries` is enforced.
7. **Stage:** the version is written to `state.data_dir/feeds/<source>/versions/<version>/` (mode 0600).
8. **Activate:** see below. `current` is a symlink switched atomically, for whoever looks at the directory. `state.json` says which version is current, also where there are no symlinks.
9. **Retain:** the active version and two previous ones are kept for rollback, and older ones are removed.

Stored versions are re-verified (signature and hashes) when loaded at start-up, so on-disk tampering is detected.

## Staged activation, promotion and rollback

With `activation: staged` (the default), a new version first runs in shadow for `staging_period`:

- its IP and ASN decisions are recorded as shadow decisions, while the previous version's enforced decisions stay in force (so a staged version that removes everything cannot switch protection off before it is judged);
- its scenarios run beside the previous version's, loaded under their names with an `@staged` suffix, and record shadow decisions. The previous version's scenarios keep enforcing, including any that the staged version changes under the same name;
- its JA4 and correlation indicators add no score, while the previous version's keep scoring.

Every request that a staged decision or scenario would have enforced, and nothing live does, is counted, and the staged content is judged on every maintenance tick (every 10 seconds). If at any point enforcing it would have crossed the rollback thresholds (over the last `rollback.window`, or since the trial began with the stricter post-update factor from [rollout.md](rollout.md)), and what is live neither crosses them by itself nor makes up more than `rollback.scenario_share` of it, the result is recorded and the version is rejected and rolled back, so a spike early in the period is not forgotten, and one late in it is not averaged away. Otherwise it is promoted when the period passes: its decisions are enforced and its indicators score. A restart during staging restarts the staging clock, because the counts are held in memory, unless the version had already failed, in which case it is rolled back. The version that was live before staging is restored as live beside it. Operator overrides and `scenarios.disabled` apply to the staged copies too. `activation: immediate` promotes at once.

A newer version, which may be a correction, replaces the one on trial and starts its own trial. This is possible for one `staging_period` from the start of the first trial. After that the version on trial is judged before the next one is installed, so that a feed that publishes often gets to enforce too: something is promoted within about two staging periods, if Bindii is not restarted meanwhile. `bindii feeds update <source>` replaces the version on trial at once and starts a new trial, for example with a correction that would have to wait.

Rollback happens in three ways:

- **Automatic:** every new activation, including indicator-only feeds, is reported to the rollback breaker (see [rollout.md](rollout.md)) with the feed's decision and scenario names. A spike they cause trips it at the stricter post-update thresholds. Restoring an unchanged version at start-up is not reported. When the breaker trips, Bindii is forced into shadow, and any feed activated within the breaker window that accounts for at least `rollback.scenario_share` of the enforcement is rolled back to its previous version. A spike the feed did not cause leaves it alone. The rolled-back version is remembered and never activated again.
- **Manual:** `bindii feeds rollback <source> [--reason ...]`. When there is no previous version, the source is deactivated and its decisions are removed. A running daemon applies this, `feeds update` and `feeds allow-downgrade` within about 10 seconds, because it follows the state on disk. Each source's state changes are serialised by a file lock shared by the daemon and the CLI. Network fetches run outside the lock, and state is re-read before anything is installed, so a poll in progress can never undo a rollback or a downgrade floor.
- **Restarts:** feed decisions are reconciled by their tag (`feed/<source>` for live indicators, `feed/<source>@staged` for staged ones), not by remembered IDs, so after a restart any decision the active version no longer lists is removed. A rollback also removes the decisions the rolled-back version's scenarios made. At start-up, feed decisions and scenario files of sources that are no longer configured are removed.
- **Staged versions are never rollback targets:** only versions that were promoted (or activated directly) are kept as previous versions, so a rollback never enforces content that was not judged.
- **Expiry:** an expired feed keeps enforcing, with warnings, until a new version arrives. With `expired_grace` set, it stops enforcing that long after expiry, also while a newer version is on trial. A version that expires during its trial ends the trial, and the one that enforces goes on. That state is saved, so it stays off across ticks and restarts until a new version is installed.

To install an older version on purpose, run `bindii feeds allow-downgrade <source> <version>`, then `bindii feeds update <source>`.

## Bundle format

A bundle is a tar archive compressed with zstd (`.bundle.tar.zst`):

```
manifest.json
indicators/ipv4.txt          # one address or CIDR per line; # comments; optional action= and reason= columns
indicators/ipv6.txt
indicators/asns.txt          # 64500 or AS64500
indicators/ja4.txt
indicators/correlation.txt
scenarios/*.yaml
decoys/*.tmpl                # optional
CHANGELOG.md
```

`manifest.json`:

```json
{
  "schema": 1,
  "feed": "bindii-community",
  "version": "2026.12.21.1",
  "created_at": "2026-12-21T00:00:00Z",
  "expires_at": "2027-01-21T00:00:00Z",
  "min_bindii_version": "0.3.0",
  "files": [
    {"path": "indicators/ipv4.txt", "sha256": "...", "size": 18233, "entries": 812}
  ],
  "signature": {"algorithm": "ed25519", "key_id": "b3f1...", "sig": "base64..."}
}
```

- **What the signature covers:** the canonical JSON of the manifest without `signature`, meaning the manifest's fields in a fixed order, UTC times, no insignificant whitespace and no HTML escaping. The manifest lists every file's SHA-256, so verifying the manifest verifies the content.
- **Key ID:** the first 16 hex characters of the SHA-256 of the raw public key.
- **Delta bundles** carry `base_version` and hold only additions:
  - Indicator lines are appended to the base's files.
  - Scenario and decoy files replace the base's.
  - `removed` maps indicator files to removed entries, and maps scenario or decoy files to `null` to delete them.
  - `result` lists every file of the full target version. The applied result must match it exactly, so a delta-built version is as authenticated as a full bundle.
  - If the local version does not match `base_version`, or anything in the delta fails, Bindii fetches the full bundle instead.

### index.json

A source publishes `index.json` next to its bundles. It is signed the same way and lists:

- `latest`: the latest version;
- `full`: the full bundle, with its URL (relative to the index), SHA-256 and size;
- `deltas`: the available deltas, each with its `base`;
- `expires_at`: when the index expires. An index past it is refused, which stops a stale index being replayed. A `304 Not Modified` does not extend it: once it has passed, Bindii fetches the index in full again. Re-sign the index before it expires.

## Publishing

```sh
bindii feeds keygen --out feed.key                 # private key (0600, keep offline); prints the public key
bindii feeds build ./content --feed bindii-community --version 2026.12.21.1 --validity 720h
bindii feeds sign bindii-community-2026.12.21.1.bundle.tar.zst --key feed.key
bindii feeds verify bindii-community-2026.12.21.1.bundle.tar.zst --key ed25519:...
bindii feeds index bindii-community-2026.12.21.1.bundle.tar.zst --key feed.key \
  --delta bindii-community-2026.12.20.1-to-2026.12.21.1.bundle.tar.zst
```

How the steps fit together:

- **Building:** `build` validates indicators and scenarios first, so a broken bundle is never published. With `--key`, it signs in one step.
- **Signing separately:** `sign` lets the private key stay on a separate signing machine. Only the manifest is signed, and the content never needs to travel there.
- **Delta bundles:** for a delta, pass `--base <version> --base-dir <dir with the base content> --full <dir with the complete new content> --removed removed.json` to `build`. Before signing, `build` checks that applying the delta to the base reproduces `--full` exactly, so a publishing mistake never reaches subscribers.
- **Hosting:** serve the directory of bundles and `index.json` from any HTTPS location, such as a GitHub release, an S3 bucket or a plain web server.

### Keys, rotation and revocation

Trust is re-checked whenever it changes. When `trusted_keys`, `revoked_keys`, `subscribe` or `allow_broad_cidrs` change on reload, the live version is re-verified and re-applied under the new policy within about 10 seconds. Content that no longer verifies is removed, decisions included, and the source is marked `evicted`; a fresh verifiable copy of any acceptable version, even the same version re-signed with a trusted key, is installed on the next update. At start-up, a stored version that fails verification is removed the same way, never kept.


- **Several trusted keys:** a source may list several trusted keys. To rotate, publish the new public key and have subscribers add it next to the old one. Then start signing with the new key, and finally ask subscribers to remove the old key. Cross-signed key handover (a new key vouched for by the old one, as in TUF) is not implemented in v1: subscribers add new keys by configuration.
- **Revoking a compromised key:** add its key ID to `feeds.revoked_keys` (`bindii feeds verify` prints the key ID that signed a bundle). Revocation takes precedence over trust, so it works even before the key is removed from `trusted_keys`.

## Offline and air-gapped use

For hosts without internet access:

1. On a connected machine, download the bundle and verify it with `bindii feeds verify --key ...`.
2. Copy it (by USB or any transfer) into the source's incoming directory on the air-gapped host. The file name must end in `.bundle.tar.zst`.
3. Bindii picks it up on its next poll, or immediately with `bindii feeds update <source>`. It applies exactly the same verification, policy, staging and rollback as for downloads.

Bundles are tried newest first, and the first one that passes every check is installed. A newer bundle that is expired, rolled back or a delta that does not apply does not block an older acceptable one. Bundles signed by untrusted keys are logged and ignored.

## Known limits

- **Scenario failures:** a feed scenario that fails at runtime (for example, its expression panics on an unusual request) is recovered and logged by the scenario engine, but does not by itself roll the feed back. Content is compiled and validated before activation, and an enforcement spike still triggers the attributed rollback above.
- **Decoy templates:** decoy templates in bundles are verified and stored, but are not yet loaded as decoys. Decoys are configured locally (see [deception.md](deception.md)).
- **Key handover:** there is no cross-signed key handover (see above).
- **Canonical form:** the canonical JSON form follows Bindii's encoder, so use `bindii feeds` to build and sign bundles.
- **Sequential polling:** sources are polled one after another, so a feed host that stops answering delays other sources' polls by up to the two-minute request timeout. Promotion, expiry and CLI changes are applied between polls.
- **Namespaces:** feed scenarios may not use the `bindii/` or `feed/` namespaces.

## Privacy

Polling reveals the polling host's IP address to the feed host. Bindii sends no version or host details, only `User-Agent: bindii-feeds`. Set `feeds.enabled: false` to turn feeds off entirely: no polling, installed versions are not loaded, and on a hot reload everything feeds contributed (decisions, scenarios, indicators) is removed. Removing a source from the configuration removes its content the same way.

Feed indicators beyond `decision_api.max_decisions` cannot all be stored. A warning is logged when a feed reaches the limit. For offline sources, no network requests are made at all.
