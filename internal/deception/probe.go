package deception

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ProbeResult reports what the conflict check found.
type ProbeResult struct {
	// Served holds decoys the upstream serves (decoy Key -> reason).
	Served map[string]string
	// Forbidden says of those that all it had to say was 403.
	Forbidden map[string]bool
	// Clear holds decoys the upstream answered 404 or 410 for, on the path
	// and every variant: safe to enable.
	Clear map[string]bool
	// Silent says that the upstream was not there, or had nothing but errors,
	// and Alike that it answers any path, as a catch-all does.
	Silent, Alike bool
	// Errors counts decoys whose probes were inconclusive (transport
	// errors or 5xx); they stay pending and are retried.
	Errors int
}

// ReasonCatchAll is the reason in Served if the upstream answers any path.
const ReasonCatchAll = "upstream answers unknown paths (catch-all), so decoys cannot be told apart from real routes"

// verdict for one probe.
type verdict int

const (
	verdictClear   verdict = iota // 404 / 410
	verdictServed                 // the route exists
	verdictUnknown                // transport error, timeout, 5xx, or a limit on requests
)

func classify(status int) verdict {
	switch {
	case status == 0 || status >= 500 || status == http.StatusTooManyRequests || status == http.StatusRequestTimeout:
		return verdictUnknown
	case status == http.StatusNotFound || status == http.StatusGone:
		return verdictClear
	default:
		// 2xx, 401, 403, 405 and redirects mean the route exists.
		return verdictServed
	}
}

// below lists, per template, what a real server that is mounted at the path of
// a prefix decoy serves beneath it, often with a 404 for the path itself.
var below = map[string][]string{
	"mcp_fake": {"sse", "message", "messages", "stream", "session", "http", "rpc", "v1"},
}

// probeWorkers bounds concurrent probe requests.
const probeWorkers = 8

// ReasonServes says that the upstream has an endpoint.
func ReasonServes(method, path string) string { return "upstream serves " + method + " " + path }

// ProbeUpstream checks which decoys the upstream legitimately serves, so a
// decoy never shadows real content. For each decoy it probes the
// normalised path (and, for exact decoys, every variant the matcher
// serves, and for prefix decoys what a real server may have below it) with
// the decoy's own methods and an empty body.
//
//   - 404 or 410 everywhere: clear. So is 501, if a random path gets it too
//     for that method: simple servers do not know POST at all.
//   - 2xx, 401, 403, 405 or a redirect: served (the route exists).
//   - Transport errors, timeouts, other 5xx, 408 and 429: inconclusive; the
//     decoy stays pending and is retried.
//
// A random path is probed first as a baseline. An upstream that answers
// that random path with anything other than 404/410 (a catch-all router
// or an auth gateway) cannot tell decoys apart from real routes, so every
// decoy is reported served and stays disabled.
//
// Probes run on a small worker pool, never follow redirects, and never
// modify decoys: results are returned for the caller to apply.
//
// host is the Host header to send, or empty for that of the upstream: a server
// may have several sites, with different pages.
func ProbeUpstream(ctx context.Context, upstream, host string, decoys []*Decoy, client *http.Client, log *slog.Logger) ProbeResult {
	res := ProbeResult{Served: map[string]string{}, Clear: map[string]bool{}, Forbidden: map[string]bool{}}
	if log == nil {
		log = slog.Default()
	}
	base, err := url.Parse(upstream)
	if err != nil {
		return res
	}
	if client == nil {
		client = &http.Client{
			Timeout:   3 * time.Second,
			Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: probeWorkers},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		defer client.CloseIdleConnections()
	}
	at := func(path string) string {
		u := *base
		u.Path = strings.TrimSuffix(base.Path, "/") + path
		return u.String()
	}

	proto := ""
	ask := func(method, u string) int { status, _ := probe(ctx, client, method, u, host, proto); return status }

	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	random := at("/" + hex.EncodeToString(nonce))
	// Behind TLS, an application may send all who seem to come without it to the
	// same address with https.
	if _, to := probe(ctx, client, http.MethodGet, random, host, ""); to != nil && to.Scheme == "https" && strings.HasSuffix(to.Path, random[strings.LastIndex(random, "/"):]) {
		proto = "https"
	}
	switch classify(ask(http.MethodGet, random)) {
	case verdictUnknown:
		res.Errors, res.Silent = len(decoys), true
		if ctx.Err() != nil { // nobody waits for the answer any more
			return res
		}
		log.Warn("decoy conflict check could not reach the upstream; decoys stay disabled until a probe succeeds",
			"component", "deception", "upstream", base.Host, "host", host)
		return res
	case verdictServed:
		res.Alike = true
		for _, d := range decoys {
			res.Served[d.Key()] = ReasonCatchAll
		}
		log.Warn("upstream answers unknown paths; all decoys disabled for it", "component", "deception", "upstream", base.Host, "host", host)
		return res
	}

	var methodMu sync.Mutex
	unknownMethod := map[string]bool{}
	answers501 := func(method string) bool { // to anything
		methodMu.Lock()
		defer methodMu.Unlock()
		is, asked := unknownMethod[method]
		if !asked {
			is = ask(method, random) == http.StatusNotImplemented
			unknownMethod[method] = is
		}
		return is
	}

	type job struct {
		d     *Decoy
		paths []string
	}
	jobs := make(chan job)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < probeWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				methods := j.d.Methods
				if len(methods) == 0 {
					methods = []string{http.MethodGet}
				}
				state, reason, forbidden := verdictClear, "", false
			paths:
				for _, path := range j.paths {
					for _, m := range methods {
						status := ask(m, at(path))
						v := classify(status)
						if status == http.StatusNotImplemented && answers501(m) {
							v = verdictClear
						}
						switch v {
						case verdictServed:
							state, reason, forbidden = verdictServed, ReasonServes(m, path), status == http.StatusForbidden
							break paths
						case verdictUnknown:
							state = verdictUnknown
						}
					}
				}
				mu.Lock()
				switch state {
				case verdictServed:
					res.Served[j.d.Key()] = reason
					res.Forbidden[j.d.Key()] = forbidden
					log.Warn("decoy disabled because the upstream serves it", "component", "deception", "decoy", j.d.Path, "reason", reason)
				case verdictClear:
					res.Clear[j.d.Key()] = true
				default:
					res.Errors++
				}
				mu.Unlock()
			}
		}()
	}
	for _, d := range decoys {
		p := NormalisePath(d.Path)
		paths := []string{p}
		switch {
		case d.Match == MatchExact:
			for _, suf := range VariantSuffixes {
				paths = append(paths, p+suf)
			}
		case p == "/":
			continue
		default:
			root := strings.TrimSuffix(p, "/")
			paths = []string{root, root + "/", root + "/index.html"}
			for _, name := range below[d.Response] {
				paths = append(paths, root+"/"+name, root+"/"+name+"/")
			}
		}
		select {
		case jobs <- job{d: d, paths: paths}:
		case <-ctx.Done():
		}
	}
	close(jobs)
	wg.Wait()
	res.Silent = len(decoys) > 0 && res.Errors == len(decoys)
	if res.Errors > 0 && ctx.Err() == nil {
		log.Warn("decoy conflict check was inconclusive for some decoys; they stay disabled until a retry succeeds",
			"component", "deception", "upstream", base.Host, "pending", res.Errors)
	}
	return res
}

// probe returns the status, and where a redirect goes to.
func probe(ctx context.Context, c *http.Client, method, u, host, proto string) (status int, to *url.URL) {
	req, err := http.NewRequestWithContext(ctx, method, u, http.NoBody)
	if err != nil {
		return 0, nil
	}
	req.Host = host
	if proto != "" {
		req.Header.Set("X-Forwarded-Proto", proto) // as Bindii says of visitors
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; health-check)")
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	to, _ = resp.Location()
	return resp.StatusCode, to
}
