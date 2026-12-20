# Licensing decisions

Bindii is licensed under Apache-2.0. This page records licensing decisions about third-party methods and data.

## JA4 TLS client fingerprinting

**Decision:** Bindii implements JA4 (TLS client fingerprinting) natively in Go, under Apache-2.0, with the BSD 3-Clause attribution reproduced in [NOTICE](../NOTICE). Bindii does not implement any other JA4+ method.

**Why this is permitted.** FoxIO publishes two separate licences in [github.com/FoxIO-LLC/ja4](https://github.com/FoxIO-LLC/ja4):

- [`LICENSE-JA4`](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4) covers *JA4: TLS client fingerprinting only* and is the **BSD 3-Clause** licence. FoxIO's [Licensing FAQ](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md) states that JA4 is "open-source, BSD 3-Clause, same as JA3" and that FoxIO "does not have patent claims and is not planning to pursue patent coverage for JA4 TLS Client Fingerprinting".
- [`LICENSE`](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE) is the **FoxIO License 1.1**, which covers the JA4+ methods (JA4S, JA4H, JA4L, JA4LS, JA4X, JA4SSH, JA4T, JA4TS, JA4TScan, JA4D and later additions). It only permits non-commercial use, and FoxIO describes those methods as patent pending.

BSD 3-Clause is a permissive licence that is compatible with Apache-2.0: BSD-licensed code (and, more so, an independent implementation of a BSD-licensed specification) can be included in an Apache-2.0 project as long as the copyright notice, conditions and disclaimer are retained in source and in binary documentation. Bindii does this in `NOTICE`, which GoReleaser ships in release archives alongside `LICENSE`. Bindii does not use the FoxIO name to endorse or promote the project.

The issue that introduced this feature (#3) assumed JA4 itself was under the FoxIO License 1.1. That applies only to JA4+. The FoxIO License 1.1 is **not** compatible with Apache-2.0 distribution (it restricts commercial use, which Apache-2.0 permits), so Bindii must not implement JA4+ methods. In particular:

- **HTTP header fingerprint:** Bindii's `HeaderFP` is its own format (a truncated SHA-256 of the HTTP version and header names, in wire order where captured, otherwise sorted presence). It is **not** JA4H and does not follow the JA4H layout.
- **HTTP/2 fingerprint:** Bindii uses the SETTINGS | WINDOW_UPDATE | PRIORITY | pseudo-header order layout described in Akamai's public research on passive HTTP/2 client fingerprinting (Shuster and Segal, Black Hat EU 2017). That is a description of observable protocol behaviour, not licensed code; the hash is Bindii's own (12 hex characters of SHA-256).
- **No JA4S, JA4X, JA4L, JA4T or JA4SSH.** Server, certificate, latency, TCP and SSH fingerprints are out of scope. Any future proposal to add them needs a separate licence from FoxIO or must be dropped.

**Fallback if the terms change.** JA4 output is a correlation signal, not a hard dependency. If FoxIO relicensed JA4 in future versions, the existing BSD-licensed version of the method remains usable under its terms. If a contributor or downstream distributor cannot accept the BSD attribution requirement, they can switch the TLS fingerprint to an Apache-2.0-clean format without changing any other component, because consumers use `Client.JA4` only as an opaque string in the correlation key and in logs.

## Reference test vectors

`internal/identity/testdata/clienthello/*.bin` are TLS ClientHello records extracted from packet captures in the FoxIO JA4 repository (`pcap/`), which is covered by the same BSD 3-Clause licence for JA4. Expected values come from FoxIO's published baselines (for example `zeek/testing/Baseline/tests.ja4-tls-grease`) and the worked example in `technical_details/JA4.md`.

## GeoIP data

Bindii does not ship GeoIP databases. Operators supply MaxMind GeoLite2 or DB-IP Lite MMDB files under those providers' own terms (GeoLite2 requires accepting MaxMind's EULA; DB-IP Lite is CC BY 4.0 and requires attribution where the data is displayed).
