# Contributing to Bindii

Thanks for helping. Bindii is a security tool, so correctness, small dependencies and clear behaviour matter more than feature count.

## Getting started

1. Install Go 1.27 or newer (the version in `go.mod`).
2. Install the tools CI uses:

   ```sh
   go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
   go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
   ```

3. Run the checks before you open a pull request:

   ```sh
   go build ./...
   go vet ./...
   go test -race ./...
   golangci-lint run
   govulncheck ./...
   go mod tidy && git diff --exit-code go.mod go.sum
   ```

## Conventions

- Layout: binaries in `cmd/`, private code in `internal/`, public API only in `pkg/`. `internal/` packages must not import each other cyclically; define narrow interfaces on the consumer side.
- Prefer the standard library. New dependencies need a reason in the pull request.
- Every log line carries a `component` attribute. Never log secrets, tokens, cookies or full request bodies; use `logging.Redact`.
- Parsing of untrusted input (headers, TLS records, frames, feeds, scenarios) must be bounds-checked and covered by fuzz tests. Malformed input must never panic.
- Use Australian English in docs, comments and commit messages. No em dashes and no emojis.
- Write tests alongside code. Race-free tests are required.
- For state that many things change (decisions, feeds, sequences, what passes through the proxy), extend the randomised tests that compare the code with a plain model. They name the seed of a failure: `MODEL_SEEDS=9123:1 go test -run TestStoreAgainstModel ./internal/decision` repeats it, and `MODEL_SEEDS=5000` runs that many. The nightly workflow tries new seeds every time.

## Commits and pull requests

- Keep commits focused with a short imperative subject line.
- Reference the issue you are working on, for example `Closes #12`.
- Describe behaviour changes, configuration changes and any security impact.

## Code of conduct

Participation is covered by the [Code of Conduct](CODE_OF_CONDUCT.md).
