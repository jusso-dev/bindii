# Decoy templates

Response templates served for decoy routes (see [docs/deception.md](../docs/deception.md)). They are embedded in the binary with `go:embed`.

Templates use Go `text/template` with these fields:

| Field | Value |
| --- | --- |
| `{{.Canary N}}` | A unique canary value for this client and request. Each `N` is a separate value |
| `{{.Host}}` | The request host |
| `{{.Path}}` | The normalised request path |
| `{{.Date}}` | Today's date (YYYY-MM-DD) |
| `{{.Unix}}` | The current Unix time |

Templates must never contain real secrets or capture credentials. The fake login form posts back to itself and submitted bodies are discarded after hashing.
